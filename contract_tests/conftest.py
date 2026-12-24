"""The HTTP contract suite: black-box checks of the public API, from the runner container on the compose network
(scripts/contract.sh starts and stops everything).

    TARGET_URL    the API, http://api:8000 unless set
    RESULTS_DIR   where recordings go (the differential run, and response fixtures for the UI tests), and what the
                  phases hand on: accounts.json, the names and passwords that accounts.py made, and secrets.txt, every
                  cookie value seen, which check_logs.py then looks for in the logs

Only the standard library talks HTTP (http.client, and a raw socket for chunked bodies and early answers), so nothing
between the suite and the server rewrites requests. A request is made as AMY unless a test names another Browser, or
None for nobody.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))  # tests/helpers.py builds the synthetic emails

SAMPLES = ROOT / "samples"
TARGET = urlsplit(os.environ.get("TARGET_URL", "http://api:8000"))
RESULTS = Path(os.environ.get("RESULTS_DIR", "/results"))
RULES_VERSION = "a39288cb01ce"  # rules_version() of phishing_detector: a change in any of its files changes it
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
EMPTY_INPUT_ERROR = "send an email file (field 'email') or pasted text (field 'text')"
# The phases scripts/contract.sh selects with these variables skip every test of the other phases. A mistyped
# phase name would skip them all and pass, so a session with one of them set must pass at least one test.
PHASE_VARIABLES = ("FAULT", "DIFF_PHASE", "SESSIONS", "SLOW_CLIENTS")


# The people accounts.py makes: acme's admin, analyst and employee, and the admin of another organisation.
OLGA, IVAN, AMY, GUS = "olga@acme", "ivan@acme", "amy@acme", "gus@globex"
ACCESS, REFRESH = "__Host-Http-access", "__Host-Http-refresh"
CLEARED = [f"{name}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict" for name in (ACCESS, REFRESH)]


class Browser:
    """One browser's cookies: each request sends them, and every Set-Cookie of an answer changes them. (Python's own
    cookie jar doesn't send Secure cookies over plain http, which browsers do for the local address.)"""

    def __init__(self, cookies: dict[str, str] | None = None):
        self.cookies = dict(cookies or {})

    def header(self) -> str:
        return "; ".join(f"{name}={value}" for name, value in self.cookies.items())

    def take(self, set_cookies: list[str]) -> None:
        for text in set_cookies:
            name, _, value = text.partition(";")[0].partition("=")
            if value:
                never_logged(value)
                self.cookies[name] = value
            else:
                self.cookies.pop(name, None)

    def copy(self) -> Browser:
        return Browser(self.cookies)


def never_logged(*texts: str) -> None:
    """check_logs.py fails when a saved log holds one of these."""
    with (RESULTS / "secrets.txt").open("a", encoding="utf-8") as file:
        file.write("".join(text + "\n" for text in texts))


def pytest_terminal_summary(terminalreporter):
    """Where each failed test stopped, as an error that GitHub shows on the run's page: the place and the error's class. Not
    its message, which can hold a cookie."""
    for report in terminalreporter.stats.get("failed", []) + terminalreporter.stats.get("error", []):
        crash = getattr(report.longrepr, "reprcrash", None)
        error = re.match(r"\w+(?=:)", crash.message) if crash else None
        print(f"\n::error title={report.nodeid}::{error[0] if error else 'failed'} at "
              f"{f'{Path(crash.path).name} line {crash.lineno}' if crash else '?'}")


def password_of(name: str) -> str:
    return json.loads((RESULTS / "accounts.json").read_text(encoding="utf-8"))[name]


def sign_in(name: str, password: str | None = None, target=TARGET) -> Browser:
    browser = Browser()
    response = post_json("/api/session", {"name": name, "password": password or password_of(name)}, browser, target=target)
    assert response.status == 200 and set(browser.cookies) == {ACCESS, REFRESH}, (response.status, response.body)
    return browser


_signing_in = threading.Lock()
_default: Browser | None = None


def default_browser() -> Browser:
    """AMY's, signed in when first needed: most of the API needs no more than an employee."""
    global _default
    with _signing_in:
        if _default is None:
            _default = sign_in(AMY)
        return _default


DEFAULT = object()


def _browser(given) -> Browser:
    return default_browser() if given is DEFAULT else given or Browser()


@dataclass
class Response:
    status: int
    headers: dict[str, str]  # lower-case names
    body: bytes
    seconds: float
    set_cookies: list[str]

    def json(self):
        return json.loads(self.body)

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


def _response(answer: http.client.HTTPResponse, started: float, browser: Browser) -> Response:
    data, headers = answer.read(), answer.getheaders()
    set_cookies = [value for name, value in headers if name.lower() == "set-cookie"]
    browser.take(set_cookies)
    return Response(answer.status, {k.lower(): v for k, v in headers}, data, time.perf_counter() - started, set_cookies)


def request(method: str, path: str, body: bytes | None = None, headers: dict | None = None, browser=DEFAULT,
            timeout: float = 30, target=TARGET, patient: bool = True) -> Response:  # fmt: skip
    """One request on a fresh connection. browser=None: without a cookie. patient: when sign-in is busy (429, or 503 for a
    refresh, with a short Retry-After), ask again after that time, as the page's user would."""
    browser = _browser(browser)
    for _ in range(10):
        response = _request(method, path, body, headers, browser, timeout, target)
        wait = int(response.header("Retry-After") or 0)
        if not patient or response.status not in (429, 503) or not 0 < wait < 5:
            break
        time.sleep(wait)
    return response


def _request(method, path, body, headers, browser, timeout, target) -> Response:
    sent = {**({"Cookie": browser.header()} if browser.cookies else {}), **(headers or {})}
    connection = http.client.HTTPConnection(target.hostname, target.port or 80, timeout=timeout)
    started = time.perf_counter()
    try:
        try:
            connection.request(method, path, body=body, headers=sent)
        except (BrokenPipeError, ConnectionResetError):
            # The server may answer (413) and close before a large body is fully sent: read what it answered.
            pass
        return _response(connection.getresponse(), started, browser)
    finally:
        connection.close()


def post_json(path: str, data, browser=DEFAULT, method: str = "POST", headers: dict | None = None, **options) -> Response:
    return request(method, path, json.dumps(data).encode(), {"Content-Type": "application/json", **(headers or {})}, browser, **options)


CHUNK = 64 * 1024  # bytes per chunk of a chunked body
EARLY_WAIT = 5.0  # seconds to wait for an answer sent before the body (only the headers have been sent)
CONNECTION_LOST = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, http.client.RemoteDisconnected)


def raw_request(method: str, path: str, body: bytes = b"", headers: dict | None = None, *, chunked: bool = False,
                browser=DEFAULT, early: bool = False, timeout: float = 30) -> Response | None:  # fmt: skip
    """One request written to a raw socket, for what http.client doesn't send: a chunked body (Transfer-Encoding:
    chunked, no Content-Length), or an answer read after only the headers.

    early=True: the server must answer before any of the body is sent (within EARLY_WAIT s); the body is then sent
    anyway, so the server has to drop or swallow it, and the early answer is returned. Otherwise the whole body is
    sent first. Returns None when the connection was lost with no answer (the server may close it while a large
    body is still being sent)."""
    browser = _browser(browser)
    sock = socket.create_connection((TARGET.hostname, TARGET.port or 80), timeout=timeout)
    started = time.perf_counter()
    try:
        lines = [f"{method} {path} HTTP/1.1", f"Host: {TARGET.netloc}", "Connection: close"]
        sent = {**({"Cookie": browser.header()} if browser.cookies else {}), **(headers or {})}
        lines += [f"{name}: {value}" for name, value in sent.items()]
        lines.append("Transfer-Encoding: chunked" if chunked else f"Content-Length: {len(body)}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        if early:
            sock.settimeout(EARLY_WAIT)
            try:
                answer = _read_answer(sock, method, started, browser)
            except TimeoutError:
                raise AssertionError(f"{method} {path}: no answer within {EARLY_WAIT} s, before the body") from None
            sock.settimeout(timeout)
            try:
                _send_body(sock, body, chunked)
            except (OSError, *CONNECTION_LOST):
                pass  # the server closed the connection after its answer: nothing more to send
            return answer
        try:
            _send_body(sock, body, chunked)
        except CONNECTION_LOST:
            pass  # the server may answer and close before a large body is fully sent: read what it answered
        try:
            return _read_answer(sock, method, started, browser)
        except CONNECTION_LOST:
            return None
    finally:
        sock.close()


def raw_bytes(head: list[str], body: bytes = b"", *, browser=DEFAULT, half_close: bool = False,
              timeout: float = 30) -> Response | None:  # fmt: skip
    """Exact bytes on a raw socket, for requests no client library sends: repeated headers, broken chunk framing, a
    body shorter than its Content-Length. `head` is the request line and the header lines; the Cookie, Connection: close
    and nothing else are added. half_close: the client shuts its sending side after the body, as a client that sent
    less than it announced and stopped. Returns None when the connection closed with no answer."""
    browser = _browser(browser)
    cookie = [f"Cookie: {browser.header()}"] if browser.cookies else []
    sock = socket.create_connection((TARGET.hostname, TARGET.port or 80), timeout=timeout)
    started = time.perf_counter()
    try:
        sock.sendall(("\r\n".join([*head, *cookie, "Connection: close"]) + "\r\n\r\n").encode("latin-1") + body)
        if half_close:
            sock.shutdown(socket.SHUT_WR)
        try:
            return _read_answer(sock, head[0].split()[0], started, browser)
        except CONNECTION_LOST:
            return None
    finally:
        sock.close()


def _send_body(sock: socket.socket, body: bytes, chunked: bool) -> None:
    for start in range(0, len(body), CHUNK):
        piece = body[start : start + CHUNK]
        sock.sendall(f"{len(piece):x}\r\n".encode() + piece + b"\r\n" if chunked else piece)
    if chunked:
        sock.sendall(b"0\r\n\r\n")


def _read_answer(sock: socket.socket, method: str, started: float, browser: Browser) -> Response:
    answer = http.client.HTTPResponse(sock, method=method)  # reads by Content-Length or chunks, not until close
    answer.begin()
    return _response(answer, started, browser)


def assert_security_headers(response: Response, *, request_id: str | None = None) -> None:
    for name, value in SECURITY_HEADERS.items():
        assert response.header(name) == value, (name, response.status)
    assert response.header("X-Request-Id"), response.status
    if request_id:
        assert response.header("X-Request-Id") == request_id


def assert_error_body(response: Response, status: int) -> None:
    """400 for a body that can't be read, 404, 405 and 500: JSON {"error": ...}, never a server's HTML page."""
    assert response.status == status
    assert response.header("Content-Type").startswith("application/json") and set(response.json()) == {"error"}


def multipart(fields: list[tuple[str, bytes, str | None]]) -> tuple[bytes, str]:
    """A multipart/form-data body: (name, value, filename or None for a plain field)."""
    boundary = uuid.uuid4().hex
    body = b""
    for name, value, filename in fields:
        disposition = f'form-data; name="{name}"' + (f'; filename="{filename}"' if filename is not None else "")
        body += f"--{boundary}\r\nContent-Disposition: {disposition}\r\n\r\n".encode() + value + b"\r\n"
    return body + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"


def scan_file(raw: bytes, filename: str = "mail.eml", headers: dict | None = None, **options) -> Response:
    body, content_type = multipart([("email", raw, filename)])
    return request("POST", "/api/scan", body, {"Content-Type": content_type, **(headers or {})}, **options)


def scan_text(text: str, headers: dict | None = None, **options) -> Response:
    body, content_type = multipart([("text", text.encode("utf-8"), None)])
    return request("POST", "/api/scan", body, {"Content-Type": content_type, **(headers or {})}, **options)


def record_fixture(name: str, data) -> None:
    """Keep a response body for the UI's type-guard tests (frontend/src/api/fixtures)."""
    folder = RESULTS / "fixtures"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")


_passed = 0


def pytest_runtest_logreport(report) -> None:
    global _passed
    if report.when == "call" and report.passed:
        _passed += 1


def pytest_sessionfinish(session, exitstatus) -> None:
    phases = [f"{name}={os.environ[name]}" for name in PHASE_VARIABLES if os.environ.get(name)]
    if phases and _passed == 0 and exitstatus == pytest.ExitCode.OK:
        print(f"\nno test passed with {', '.join(phases)}: a mistyped phase name skips every test")
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
