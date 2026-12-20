"""The HTTP contract suite: black-box checks of the public API, run against today's Flask app (legacy) and the new
Spring Boot API, from the runner container on the compose network (scripts/contract.sh starts and stops everything).

    TARGET_URL    http://legacy:8000 or http://api:8000
    TARGET_KIND   legacy or java: the intended differences (allowed_differences.md) are checked per kind
    BASIC_AUTH_USER, BASIC_AUTH_PASSWORD   the stack's Basic-auth placeholders; read here, never printed
    RESULTS_DIR   where recordings go (the differential run, and response fixtures for the UI tests)

Only the standard library talks HTTP (http.client, and a raw socket for chunked bodies and early answers), so nothing
between the suite and the server rewrites requests.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))  # tests/helpers.py builds the synthetic emails, as in the web app's tests

SAMPLES = ROOT / "samples"
TARGET = urlsplit(os.environ.get("TARGET_URL", "http://legacy:8000"))
KIND = os.environ.get("TARGET_KIND", "legacy")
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
PHASE_VARIABLES = ("FAULT", "DIFF_PHASE", "SHARED")


def basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


AUTH = basic(os.environ.get("BASIC_AUTH_USER", ""), os.environ.get("BASIC_AUTH_PASSWORD", ""))


@dataclass
class Response:
    status: int
    headers: dict[str, str]  # lower-case names
    body: bytes
    seconds: float

    def json(self):
        return json.loads(self.body)

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


def request(method: str, path: str, body: bytes | None = None, headers: dict | None = None, auth: str | None = AUTH,
            timeout: float = 30) -> Response:  # fmt: skip
    """One request on a fresh connection. auth=None sends no Authorization header."""
    sent = dict(headers or {})
    if auth is not None:
        sent.setdefault("Authorization", auth)
    connection = http.client.HTTPConnection(TARGET.hostname, TARGET.port or 80, timeout=timeout)
    started = time.perf_counter()
    try:
        try:
            connection.request(method, path, body=body, headers=sent)
        except (BrokenPipeError, ConnectionResetError):
            # The server may answer (413) and close before a large body is fully sent: read what it answered.
            pass
        response = connection.getresponse()
        data = response.read()
        return Response(response.status, {k.lower(): v for k, v in response.getheaders()}, data, time.perf_counter() - started)
    finally:
        connection.close()


CHUNK = 64 * 1024  # bytes per chunk of a chunked body
EARLY_WAIT = 5.0  # seconds to wait for an answer sent before the body (only the headers have been sent)
CONNECTION_LOST = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, http.client.RemoteDisconnected)


def raw_request(method: str, path: str, body: bytes = b"", headers: dict | None = None, *, chunked: bool = False,
                auth: str | None = AUTH, early: bool = False, timeout: float = 30) -> Response | None:  # fmt: skip
    """One request written to a raw socket, for what http.client doesn't send: a chunked body (Transfer-Encoding:
    chunked, no Content-Length), or an answer read after only the headers.

    early=True: the server must answer before any of the body is sent (within EARLY_WAIT s); the body is then sent
    anyway, so the server has to drop or swallow it, and the early answer is returned. Otherwise the whole body is
    sent first. Returns None when the connection was lost with no answer (the server may close it while a large
    body is still being sent)."""
    sock = socket.create_connection((TARGET.hostname, TARGET.port or 80), timeout=timeout)
    started = time.perf_counter()
    try:
        lines = [f"{method} {path} HTTP/1.1", f"Host: {TARGET.netloc}", "Connection: close"]
        sent = {**({"Authorization": auth} if auth else {}), **(headers or {})}
        lines += [f"{name}: {value}" for name, value in sent.items()]
        lines.append("Transfer-Encoding: chunked" if chunked else f"Content-Length: {len(body)}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        if early:
            sock.settimeout(EARLY_WAIT)
            try:
                answer = _read_answer(sock, method, started)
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
            return _read_answer(sock, method, started)
        except CONNECTION_LOST:
            return None
    finally:
        sock.close()


def raw_bytes(head: list[str], body: bytes = b"", *, half_close: bool = False, timeout: float = 30) -> Response | None:
    """Exact bytes on a raw socket, for requests no client library sends: repeated headers, broken chunk framing, a
    body shorter than its Content-Length. `head` is the request line and the header lines; the Host, Connection: close
    and nothing else are added. half_close: the client shuts its sending side after the body, as a client that sent
    less than it announced and stopped. Returns None when the connection closed with no answer."""
    sock = socket.create_connection((TARGET.hostname, TARGET.port or 80), timeout=timeout)
    started = time.perf_counter()
    try:
        sock.sendall(("\r\n".join([*head, "Connection: close"]) + "\r\n\r\n").encode("latin-1") + body)
        if half_close:
            sock.shutdown(socket.SHUT_WR)
        try:
            return _read_answer(sock, head[0].split()[0], started)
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


def _read_answer(sock: socket.socket, method: str, started: float) -> Response:
    answer = http.client.HTTPResponse(sock, method=method)  # reads by Content-Length or chunks, not until close
    answer.begin()
    data = answer.read()
    return Response(answer.status, {k.lower(): v for k, v in answer.getheaders()}, data, time.perf_counter() - started)


def assert_security_headers(response: Response, *, request_id: str | None = None) -> None:
    for name, value in SECURITY_HEADERS.items():
        assert response.header(name) == value, (name, response.status)
    assert response.header("X-Request-Id"), response.status
    if request_id:
        assert response.header("X-Request-Id") == request_id


def multipart(fields: list[tuple[str, bytes, str | None]]) -> tuple[bytes, str]:
    """A multipart/form-data body: (name, value, filename or None for a plain field)."""
    boundary = uuid.uuid4().hex
    body = b""
    for name, value, filename in fields:
        disposition = f'form-data; name="{name}"' + (f'; filename="{filename}"' if filename is not None else "")
        body += f"--{boundary}\r\nContent-Disposition: {disposition}\r\n\r\n".encode() + value + b"\r\n"
    return body + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"


def scan_file(raw: bytes, filename: str = "mail.eml", headers: dict | None = None, timeout: float = 30) -> Response:
    body, content_type = multipart([("email", raw, filename)])
    return request("POST", "/api/scan", body, {"Content-Type": content_type, **(headers or {})}, timeout=timeout)


def scan_text(text: str, headers: dict | None = None, timeout: float = 30) -> Response:
    body, content_type = multipart([("text", text.encode("utf-8"), None)])
    return request("POST", "/api/scan", body, {"Content-Type": content_type, **(headers or {})}, timeout=timeout)


def record_fixture(name: str, data) -> None:
    """Keep a response body for the UI's type-guard tests (frontend/src/api/fixtures)."""
    folder = RESULTS / "fixtures" / KIND
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")


@pytest.fixture(scope="session")
def kind() -> str:
    return KIND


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
