"""The public contract of today's web app, checked over HTTP: health, auth, headers, scans, input paths, size limits,
history and version. Where the new API differs on purpose (allowed_differences.md), the check depends on the kind.
Values pinned here are what today's Flask app does, observed on 2026-12-18."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from urllib.parse import quote, urlencode

import pytest

from conftest import (AUTH, EMPTY_INPUT_ERROR, KIND, RULES_VERSION, SAMPLES, SECURITY_HEADERS, basic, multipart, record_fixture,
                      request, scan_file, scan_text)  # fmt: skip
from helpers import make_email

EXPECTED = {
    "phishing_lookalike_sender.eml": "phishing", "phishing_spoofed_bank.eml": "phishing",
    "phishing_invoice_attachment.eml": "phishing", "phishing_html_form.eml": "phishing",
    "phishing_archive_password.eml": "phishing", "phishing_idn_link.eml": "phishing",
    "suspicious_prize.eml": "suspicious", "legit_newsletter.eml": "likely_legitimate",
    "legit_receipt.eml": "likely_legitimate", "legit_internal.eml": "likely_legitimate",
    "legit_modern_newsletter.eml": "likely_legitimate", "legit_shared_document.eml": "likely_legitimate",
    "legit_mfa_code.eml": "likely_legitimate", "plain_phishing.txt": "phishing", "plain_legit.txt": "likely_legitimate",
}  # fmt: skip  (tests/test_samples.py)
RESULT_KEYS = {"input_type", "verdict", "score", "indicators", "notes", "sender_domain", "email_sha256", "history_status",
               "raised_from", "raise_reason", "cached"}  # fmt: skip
UNAUTHORIZED = {"error": "authentication required"}
WWW_AUTHENTICATE = 'Basic realm="phishing-detector", charset="UTF-8"'
URLENCODED = {"Content-Type": "application/x-www-form-urlencoded"}


def assert_security_headers(response, *, request_id: str | None = None):
    for name, value in SECURITY_HEADERS.items():
        assert response.header(name) == value, (name, response.status)
    assert response.header("X-Request-Id"), response.status
    if request_id:
        assert response.header("X-Request-Id") == request_id


def assert_error_body(response, status: int):
    """404, 405 and 500: Werkzeug's HTML page today, JSON {"error": ...} in the new API (difference 1)."""
    assert response.status == status
    if KIND == "legacy":
        assert response.header("Content-Type").startswith("text/html")
    else:
        assert response.header("Content-Type").startswith("application/json") and set(response.json()) == {"error"}


# --- health --------------------------------------------------------------------------------------------------------


def test_healthz_is_exactly_status_ok_without_auth():
    response = request("GET", "/healthz", auth=None)
    assert response.status == 200 and response.body in (b'{"status":"ok"}', b'{"status":"ok"}\n')
    assert response.json() == {"status": "ok"} and response.header("Content-Type").startswith("application/json")
    assert_security_headers(response)
    head = request("HEAD", "/healthz", auth=None)
    assert head.status == 200 and head.body == b""


def test_healthz_is_exempt_by_exact_path_only():
    assert request("GET", "/healthz/", auth=None).status == 401
    assert_error_body(request("POST", "/healthz", auth=None), 405)


# --- auth ----------------------------------------------------------------------------------------------------------

USER, PASSWORD = base64.b64decode(AUTH.split()[1]).decode().split(":", 1)
REFUSED = {
    "missing": None,
    "wrong user": basic("not-the-user", PASSWORD),
    "wrong password": basic(USER, "not-the-password"),
    "bearer": "Bearer x",
    "bad base64": "Basic !!!!",
    "no padding": "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode().rstrip("="),
    "two spaces": "Basic  " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode(),
    "colon in the password": basic(USER, PASSWORD + ":x"),  # split at the first colon
    "not UTF-8": "Basic " + base64.b64encode(USER.encode() + b":" + PASSWORD.encode() + b"\xe9").decode(),
}


@pytest.mark.parametrize("header", REFUSED.values(), ids=REFUSED.keys())
def test_wrong_credentials_get_401_with_the_challenge(header):
    for method, path in (("GET", "/api/version"), ("GET", "/api/history"), ("GET", "/"), ("POST", "/api/scan")):
        response = request(method, path, headers={"Authorization": header} if header else {}, auth=None)
        assert response.status == 401, (method, path)
        assert response.json() == UNAUTHORIZED and response.header("WWW-Authenticate") == WWW_AUTHENTICATE
        assert_security_headers(response)


@pytest.mark.parametrize("scheme", ["Basic", "basic", "BASIC"])
def test_the_scheme_is_case_insensitive(scheme):
    assert request("GET", "/api/version", auth=AUTH.replace("Basic", scheme, 1)).status == 200


def test_unknown_paths_need_auth_before_they_are_404():
    assert request("GET", "/no/such/path", auth=None).status == 401
    response = request("GET", "/no/such/path")
    assert_error_body(response, 404)
    assert_security_headers(response)


def test_wrong_methods_are_405():
    for method, path in (("GET", "/api/scan"), ("DELETE", "/api/history"), ("PUT", "/api/version")):
        response = request(method, path)
        assert_error_body(response, 405)
        assert_security_headers(response)


# --- headers and request ids ------------------------------------------------------------------------------------------


def test_request_ids_are_echoed_when_valid():
    assert_security_headers(request("GET", "/api/version", headers={"X-Request-Id": "abc.DEF_1-2"}), request_id="abc.DEF_1-2")
    invalid = request("GET", "/api/version", headers={"X-Request-Id": "bad id!"}).header("X-Request-Id")
    if KIND == "legacy":
        assert invalid == "bad id!"  # Flask echoes anything
    else:
        assert re.fullmatch(r"[0-9a-f]{32}", invalid)  # difference 6: replaced by a new id
    assert re.fullmatch(r"[0-9a-f]{32}", request("GET", "/api/version").header("X-Request-Id"))


# --- version -------------------------------------------------------------------------------------------------------


def test_version():
    response = request("GET", "/api/version")
    assert response.status == 200 and set(response.json()) == {"version", "rules_version"}
    assert response.json()["rules_version"] == RULES_VERSION
    record_fixture("version", response.json())


# --- scans -----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_every_sample_as_a_file(name):
    raw = (SAMPLES / name).read_bytes()
    response = scan_file(raw, filename=name)
    assert response.status == 200 and response.header("Content-Type").startswith("application/json")
    body = response.json()
    assert set(body) == RESULT_KEYS
    assert body["verdict"] == EXPECTED[name] and body["email_sha256"] == hashlib.sha256(raw).hexdigest()
    assert all(set(i) == {"id", "category", "weight", "reason", "evidence"} for i in body["indicators"])
    assert_security_headers(response)
    record_fixture(f"scan_{name.rsplit('.', 1)[0]}", body)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_every_sample_as_pasted_text(name):
    raw = (SAMPLES / name).read_bytes()
    response = scan_text(raw.decode("utf-8"))
    assert response.status == 200 and response.json()["email_sha256"] == hashlib.sha256(raw).hexdigest()
    assert response.json()["verdict"] == EXPECTED[name]


def test_a_repeat_is_cached_and_recorded_twice():
    nonce = uuid.uuid4().hex[:12]  # a new email on every run: the first scan is never in the cache
    raw = make_email(subject="Repeat check", text=f"Hello, this is the repeat check {nonce}.\n")
    first, second = scan_file(raw).json(), scan_file(raw).json()
    assert (first["cached"], second["cached"]) == (False, True)
    assert {k: v for k, v in first.items() if k != "cached"} == {k: v for k, v in second.items() if k != "cached"}
    rows = request("GET", "/api/history?limit=5").json()["scans"]
    assert [r["email_sha256"] for r in rows[:2]] == [first["email_sha256"]] * 2


def test_urlencoded_text():
    text = "Verify your account now: http://192.0.2.1/login & more"
    response = request("POST", "/api/scan", urlencode({"text": text}).encode(), URLENCODED)
    body = response.json()
    assert response.status == 200 and body["input_type"] == "body_only" and "links.ip_host" in [i["id"] for i in body["indicators"]]
    assert body["email_sha256"] == hashlib.sha256(text.encode()).hexdigest()


def test_multipart_text_keeps_crlf_and_non_ascii_bytes():
    text = "Grüße,\r\nbitte bestätigen Sie Ihr Konto.\r\n"
    body = scan_text(text).json()
    assert body["email_sha256"] == hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_a_file_part_without_a_filename_is_ignored_and_text_is_used():
    body, content_type = multipart([("email", b"From: a@example.com\r\n\r\nignored", None), ("text", b"hello from the text field", None)])
    response = request("POST", "/api/scan", body, {"Content-Type": content_type})
    assert response.status == 200 and response.json()["input_type"] == "body_only"
    assert response.json()["email_sha256"] == hashlib.sha256(b"hello from the text field").hexdigest()
    body, content_type = multipart([("email", b"From: a@example.com\r\n\r\nignored", None)])
    assert request("POST", "/api/scan", body, {"Content-Type": content_type}).status == 400


def test_an_empty_file_with_a_filename_wins_over_text_and_is_empty():
    body, content_type = multipart([("email", b"", "empty.eml"), ("text", b"hello from the text field", None)])
    response = request("POST", "/api/scan", body, {"Content-Type": content_type})
    assert (response.status, response.json()) == (400, {"error": EMPTY_INPUT_ERROR})


@pytest.mark.parametrize("blank", [b"", b" ", b" \t\r\n\x0b\x0c"], ids=["empty", "space", "all of bytes.strip"])
def test_whitespace_only_input_is_400(blank):
    for response in (scan_file(blank), request("POST", "/api/scan", b"text=" + quote(blank).encode(), URLENCODED)):
        assert (response.status, response.json()) == (400, {"error": EMPTY_INPUT_ERROR})
        assert_security_headers(response)


def test_a_json_body_or_no_body_is_400():
    for body, content_type in ((b'{"text": "hello"}', "application/json"), (b"", "text/plain")):
        response = request("POST", "/api/scan", body, {"Content-Type": content_type})
        assert (response.status, response.json()) == (400, {"error": EMPTY_INPUT_ERROR})


def test_html_in_an_email_comes_back_as_json_text():
    raw = make_email(subject="<script>alert(1)</script>", html='<a href="http://192.0.2.1/x"><script>alert(1)</script>Log in</a>')
    response = scan_file(raw)
    assert response.status == 200 and response.header("Content-Type").startswith("application/json")
    assert b"<script>" not in response.body


# --- size limits (Java mirrors Flask in all six) ---------------------------------------------------------------------


def multipart_of_size(total: int) -> tuple[bytes, str]:
    """A multipart body of exactly `total` bytes with one email file."""
    boundary = "B" * 32
    head = f'--{boundary}\r\nContent-Disposition: form-data; name="email"; filename="big.eml"\r\n\r\n'.encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    prefix = b"From: a@example.com\r\nSubject: size\r\n\r\n"
    body = head + prefix + b"x" * (total - len(head) - len(tail) - len(prefix)) + tail
    assert len(body) == total
    return body, f"multipart/form-data; boundary={boundary}"


def assert_too_large(response, *, pasted: bool = False):
    assert response.status == 413 and "larger than" in response.json()["error"]
    if pasted and KIND == "java":
        assert response.json() == {"error": "pasted text is larger than 500 KB"}  # difference 4
    else:
        assert response.json() == {"error": "upload is larger than 1024 KB"}
    assert_security_headers(response)


def test_whole_multipart_bodies_of_1_mib_and_more_are_413():
    # Flask refuses a multipart body of exactly 1,048,576 bytes too (its largest accepted is 1,048,575).
    assert scan_file_body(1_048_575).status == 200
    assert_too_large(scan_file_body(1_048_576))
    assert_too_large(scan_file_body(1_048_577))


def scan_file_body(total: int):
    body, content_type = multipart_of_size(total)
    return request("POST", "/api/scan", body, {"Content-Type": content_type})


def test_a_multipart_text_field_over_500000_bytes_is_413():
    assert scan_text("é" * 250_000).status == 200  # 500,000 UTF-8 bytes
    assert_too_large(scan_text("y" * 500_001), pasted=True)


def test_urlencoded_bodies_have_only_the_1_mib_limit():
    for size in (500_000, 500_001, 1_048_576):  # the text field itself may be longer than 500,000 bytes here
        response = request("POST", "/api/scan", b"text=" + b"z" * (size - 5), URLENCODED)
        assert response.status == 200, size
    assert_too_large(request("POST", "/api/scan", b"text=" + b"z" * (1_048_577 - 5), URLENCODED))


# --- history ---------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def at_least_101_rows():
    rows = request("GET", "/api/history?limit=100").json()["scans"]
    for n in range(max(0, 101 - len(rows))):
        assert scan_text(f"History fill {n} {hashlib.sha256(AUTH.encode()).hexdigest()[:6]}.").status == 200


@pytest.mark.parametrize(("limit", "rows"), [(None, 20), ("0", 20), ("-3", 1), ("abc", 20), ("7", 7), ("500", 100)])
def test_history_limit(at_least_101_rows, limit, rows):
    path = "/api/history" + ("" if limit is None else f"?limit={limit}")
    response = request("GET", path)
    assert response.status == 200 and len(response.json()["scans"]) == rows


@pytest.mark.parametrize("limit", [" 7", "7_0", "\u0663"])
def test_history_limit_that_only_python_parses(at_least_101_rows, limit):
    rows = len(request("GET", "/api/history?limit=" + quote(limit)).json()["scans"])
    assert rows == ({" 7": 7, "7_0": 70, "\u0663": 3}[limit] if KIND == "legacy" else 20)  # difference 13


def test_history_rows_are_newest_first_with_exactly_the_stored_columns(at_least_101_rows):
    raw = make_email(subject="Newest", text=f"Newest row {hashlib.sha256(AUTH.encode()).hexdigest()[:10]}.\n")
    sha = scan_file(raw).json()["email_sha256"]
    body = request("GET", "/api/history?limit=100").json()
    assert set(body) == {"scans"}
    scans = body["scans"]
    assert scans[0]["email_sha256"] == sha
    assert all(set(r) == {"scanned_at", "email_sha256", "sender_domain", "verdict", "score", "signals"} for r in scans)
    assert all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{6})?\+00:00", r["scanned_at"]) for r in scans)
    assert [r["scanned_at"] for r in scans] == sorted((r["scanned_at"] for r in scans), reverse=True)
    assert all(isinstance(s, str) for r in scans for s in r["signals"])
    record_fixture("history", body)


# --- the old UI and cross-site POSTs ------------------------------------------------------------------------------------


def test_the_old_static_ui():
    response = request("GET", "/static/app.js")
    if KIND == "legacy":
        assert response.status == 200
    else:
        assert_error_body(response, 404)  # difference 10: the new UI's assets are under /assets/


@pytest.mark.skipif(KIND != "java", reason="the cross-site check is new in the Java API (difference 7)")
def test_cross_site_posts_are_refused():
    body, content_type = multipart([("text", b"hello", None)])
    for headers in ({"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}, {"Origin": "http://evil.example.test"}):
        response = request("POST", "/api/scan", body, {"Content-Type": content_type, **headers})
        assert (response.status, response.json()) == (403, {"error": "cross-site request refused"}), headers
        assert_security_headers(response)
    same = request("POST", "/api/scan", body, {"Content-Type": content_type, "Sec-Fetch-Site": "same-origin"})
    assert same.status == 200


def test_results_are_json_with_the_detector_fields(kind):
    body = scan_file((SAMPLES / "phishing_spoofed_bank.eml").read_bytes()).json()
    assert json.loads(json.dumps(body)) == body and body["history_status"] in {"ok", "unavailable", "skipped"}
