"""The HTTP contract suite: black-box checks of the public API, run against today's Flask app (legacy) and the new
Spring Boot API, from the runner container on the compose network (scripts/contract.sh starts and stops everything).

    TARGET_URL    http://legacy:8000 or http://api:8000
    TARGET_KIND   legacy or java: the intended differences (allowed_differences.md) are checked per kind
    BASIC_AUTH_USER, BASIC_AUTH_PASSWORD   the stack's Basic-auth placeholders; read here, never printed
    RESULTS_DIR   where recordings go (the differential run, and response fixtures for the UI tests)

Only the standard library talks HTTP (http.client), so nothing between the suite and the server rewrites requests.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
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
RULES_VERSION = "f4601aef8d98"  # main's detector: phase 1 changes no rule
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
EMPTY_INPUT_ERROR = "send an email file (field 'email') or pasted text (field 'text')"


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


def multipart(fields: list[tuple[str, bytes, str | None]]) -> tuple[bytes, str]:
    """A multipart/form-data body: (name, value, filename or None for a plain field)."""
    boundary = uuid.uuid4().hex
    body = b""
    for name, value, filename in fields:
        disposition = f'form-data; name="{name}"' + (f'; filename="{filename}"' if filename is not None else "")
        body += f"--{boundary}\r\nContent-Disposition: {disposition}\r\n\r\n".encode() + value + b"\r\n"
    return body + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"


def scan_file(raw: bytes, filename: str = "mail.eml", **headers) -> Response:
    body, content_type = multipart([("email", raw, filename)])
    return request("POST", "/api/scan", body, {"Content-Type": content_type, **headers})


def scan_text(text: str, **headers) -> Response:
    body, content_type = multipart([("text", text.encode("utf-8"), None)])
    return request("POST", "/api/scan", body, {"Content-Type": content_type, **headers})


def record_fixture(name: str, data) -> None:
    """Keep a response body for the UI's type-guard tests (frontend/src/api/fixtures)."""
    folder = RESULTS / "fixtures" / KIND
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")


@pytest.fixture(scope="session")
def kind() -> str:
    return KIND
