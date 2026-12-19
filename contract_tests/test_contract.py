"""The public contract of today's web app, checked over HTTP: health, auth, headers, scans, input paths, size limits,
history, version, chunked bodies and the byte rules that decide each email's SHA-256. Where the new API differs on
purpose (allowed_differences.md), the check depends on the kind. Values pinned here are what today's Flask app does,
observed on 2026-12-18; the same assertions then run against the Java API."""

from __future__ import annotations

import base64
import hashlib
import re
import socket
import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlencode

import pytest

from conftest import (AUTH, EMPTY_INPUT_ERROR, KIND, RULES_VERSION, SAMPLES, TARGET, assert_security_headers, basic,
                      multipart, raw_bytes, raw_request, record_fixture, request, scan_file, scan_text)  # fmt: skip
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
MIB = 1024 * 1024
# A crash in the rules today (a bracketed URL, kept for parity until the detector-hardening task).
CRASHING_EMAIL = make_email(text="Please log in at http://[bad/login today.\n")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def assert_error_body(response, status: int):
    """400 for a body that can't be read, 404, 405 and 500: Werkzeug's HTML page today, JSON {"error": ...} in the new
    API (difference 1)."""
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
    # The right credentials in latin-1: the password's non-ASCII letter is one byte, not UTF-8's two.
    "latin-1": "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode("latin-1", errors="replace")).decode(),
}


def test_a_password_with_a_colon_and_a_non_ascii_letter_is_accepted():
    # The test placeholder has both, so the accepted case proves the split at the first colon and UTF-8 decoding.
    assert ":" in PASSWORD and not PASSWORD.isascii() and PASSWORD.encode("latin-1", errors="replace") != PASSWORD.encode()
    response = request("GET", "/api/version", auth=basic(USER, PASSWORD))
    assert response.status == 200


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
    for path in ("/no/such/path", "/error"):  # /error: Spring's error path, which a request can't call directly
        assert request("GET", path, auth=None).status == 401, path
        response = request("GET", path)
        assert_error_body(response, 404)
        assert_security_headers(response)


@pytest.mark.parametrize("path", ["/history", "/dashboard"])
def test_the_ui_pages(path):
    assert request("GET", path, auth=None).status == 401
    response = request("GET", path)
    if KIND == "legacy":
        assert_error_body(response, 404)
    else:  # difference 14: the new UI's pages serve its index.html
        assert response.status == 200 and response.header("Content-Type").startswith("text/html")
        assert response.body == request("GET", "/").body
    assert_security_headers(response)


def test_wrong_methods_are_405():
    for method, path in (("GET", "/api/scan"), ("DELETE", "/api/history"), ("PUT", "/api/version")):
        response = request(method, path)
        assert_error_body(response, 405)
        assert_security_headers(response)


def test_trace_is_refused():
    # Tomcat refuses TRACE with 405 before any filter runs, so before auth (difference 20); the Flask app checks the
    # credentials first. TRACE stays off on the API, which is Tomcat's default; no client needs it.
    anonymous = request("TRACE", "/api/version", auth=None)
    if KIND == "legacy":
        assert anonymous.status == 401 and anonymous.json() == UNAUTHORIZED
    else:
        assert_error_body(anonymous, 405)
    assert_error_body(request("TRACE", "/api/version"), 405)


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


def test_a_crash_in_the_rules_is_500_with_the_security_headers():
    response = scan_file(CRASHING_EMAIL)
    assert_error_body(response, 500)
    if KIND == "java":
        assert response.json() == {"error": "the analysis failed"}  # difference 3
    assert_security_headers(response)


def test_html_in_an_email_comes_back_as_json_text():
    raw = make_email(subject="<script>alert(1)</script>", html='<a href="http://192.0.2.1/x"><script>alert(1)</script>Log in</a>')
    response = scan_file(raw)
    assert response.status == 200 and response.header("Content-Type").startswith("application/json")
    assert b"<script>" not in response.body


# --- size limits (the Java API mirrors Flask in each of them) -------------------------------------------------------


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


# Only POST /api/scan reads a body, so only it refuses a large one. Elsewhere the answer (404, 405) comes after only
# the headers, before any of the body is sent; the server may then close the connection.
@pytest.mark.parametrize(("method", "path", "status"), [("PUT", "/api/scan", 405), ("POST", "/api/history", 405),
                                                        ("POST", "/healthz", 405), ("POST", "/nope", 404)])  # fmt: skip
def test_a_large_body_elsewhere_is_not_read(method, path, status):
    response = raw_request(method, path, b"a" * (2 * MIB), URLENCODED, early=True)
    assert_error_body(response, status)
    assert_security_headers(response)


# Nothing reads a body before the credentials are checked: an anonymous 64 MiB form gets its 401 after only the
# headers, and the app is still up afterwards (scripts/contract.sh also checks that the container never restarted).
@pytest.mark.parametrize(("method", "chunked"), [("PUT", False), ("PATCH", False), ("DELETE", False), ("PUT", True)],
                         ids=["PUT", "PATCH", "DELETE", "PUT chunked"])  # fmt: skip
def test_an_anonymous_64_mib_form_is_refused_before_it_is_read(method, chunked):
    response = raw_request(method, "/api/scan", b"a" * (64 * MIB), URLENCODED, auth=None, chunked=chunked, early=True)
    assert (response.status, response.json()) == (401, UNAUTHORIZED)
    assert request("GET", "/healthz", auth=None).status == 200


# --- chunked bodies (Transfer-Encoding: chunked, so no Content-Length to check first) --------------------------------

# A chunked urlencoded body over 1 MiB is not refused by Flask: Werkzeug's LimitedStream hands the form parser only the
# first 1,048,576 bytes. The Java API does the same for now. If it answers 413 instead, change "java" to "413" here
# (the only place the suite expects it) and list the difference in allowed_differences.md.
CHUNKED_URLENCODED_OVER_1_MIB = {"legacy": "first 1 MiB", "java": "first 1 MiB"}


def urlencoded_of_size(total: int) -> bytes:
    return b"text=" + b"z" * (total - 5)


def test_chunked_urlencoded_bodies_up_to_1_mib():
    for size in (1_048_575, 1_048_576):
        response = raw_request("POST", "/api/scan", urlencoded_of_size(size), URLENCODED, chunked=True)
        assert response.status == 200 and response.json()["email_sha256"] == sha(b"z" * (size - 5)), size


def test_chunked_urlencoded_bodies_over_1_mib():
    first_mib = sha(b"z" * (1_048_576 - 5))
    for size in (1_048_577, 2 * MIB):
        response = raw_request("POST", "/api/scan", urlencoded_of_size(size), URLENCODED, chunked=True)
        if CHUNKED_URLENCODED_OVER_1_MIB[KIND] == "first 1 MiB":
            assert response.status == 200 and response.json()["email_sha256"] == first_mib, size
        else:
            assert_too_large(response)


@pytest.mark.skipif(KIND != "java", reason="a load check of the API's urlencoded reader; the Flask app is unchanged")
def test_sixteen_bodies_of_short_pairs_at_once_leave_the_api_up():
    # 1,048,576 bytes of "a&" each (524,288 pairs, no text field), 16 at once, one per Tomcat thread. The API walks the
    # pairs one at a time; building them all first took about 30 MB per request. contract.sh checks afterwards that the
    # API container was never restarted.
    body = b"a&" * (MIB // 2)
    with ThreadPoolExecutor(16) as pool:
        answers = list(pool.map(lambda _: request("POST", "/api/scan", body, URLENCODED, timeout=60), range(16)))
    assert [(a.status, a.json()) for a in answers] == [(400, {"error": EMPTY_INPUT_ERROR})] * 16
    assert request("GET", "/healthz", auth=None).status == 200


def test_a_chunked_64_mib_scan_leaves_the_app_up():
    response = raw_request("POST", "/api/scan", urlencoded_of_size(64 * MIB), URLENCODED, chunked=True)
    # The server reads at most 1 MiB of it; it may close the connection while the rest is still being sent, and
    # then the answer is lost.
    print(f"chunked 64 MiB scan: {'connection closed, no answer' if response is None else response.status}")
    assert response is None or response.status in (200, 413)
    assert request("GET", "/healthz", auth=None).status == 200


def test_chunked_multipart_bodies_have_the_same_limits():
    for total, status in ((1_048_575, 200), (1_048_576, 413)):
        body, content_type = multipart_of_size(total)
        response = raw_request("POST", "/api/scan", body, {"Content-Type": content_type}, chunked=True)
        if status == 200:
            assert response.status == 200, total
        else:
            assert_too_large(response)
    for size, status in ((500_000, 200), (500_001, 413)):
        body, content_type = multipart([("text", b"y" * size, None)])
        response = raw_request("POST", "/api/scan", body, {"Content-Type": content_type}, chunked=True)
        if status == 200:
            assert response.status == 200 and response.json()["email_sha256"] == sha(b"y" * size), size
        else:
            assert_too_large(response, pasted=True)


def test_a_chunked_body_without_a_content_type_is_400():
    response = raw_request("POST", "/api/scan", b"text=hello", chunked=True)
    assert (response.status, response.json()) == (400, {"error": EMPTY_INPUT_ERROR})


# --- the byte rules that turn a field into the email's bytes (Werkzeug's, which the Java API ports) ------------------
# The email_sha256 is the email's identity: its cache key and its history row. These pin, on both apps, how a field's
# bytes become the scanned text, and which malformed bodies count as an empty form.

BOUNDARY = "ContractBoundary7"
MULTIPART = f"multipart/form-data; boundary={BOUNDARY}"
TEXT_FIELD = b'Content-Disposition: form-data; name="text"'
END = f"--{BOUNDARY}--\r\n".encode()
LATIN_1 = b"\r\nContent-Type: text/plain; charset=iso-8859-1"
WINDOWS_1252 = b"\r\nContent-Type: text/plain; charset=windows-1252"
NO_DISPOSITION = b"Content-Type: text/plain"


def part(headers: bytes, value: bytes) -> bytes:
    return f"--{BOUNDARY}\r\n".encode() + headers + b"\r\n\r\n" + value + b"\r\n"


# (body, Content-Type, the scanned bytes, or None for a form read as empty: 400)
BYTE_RULES = {
    # A text part is decoded with its charset only if that is ascii, us-ascii, utf-8 or iso-8859-1, otherwise as
    # UTF-8; an invalid byte becomes U+FFFD; the text is scanned encoded as UTF-8 again.
    "text part, no charset": (part(TEXT_FIELD, b"caf\xe9 \xff") + END, MULTIPART, "caf\ufffd \ufffd".encode()),
    "text part, iso-8859-1": (part(TEXT_FIELD + LATIN_1, b"caf\xe9 \xff") + END, MULTIPART, "caf\u00e9 \u00ff".encode()),
    "text part, windows-1252": (part(TEXT_FIELD + WINDOWS_1252, b"caf\xe9 \xff") + END, MULTIPART, "caf\ufffd \ufffd".encode()),
    # Urlencoded: "+" is a space; an escape that isn't valid UTF-8 stays as the escape; a broken escape stays as it
    # is; the key is unescaped too; the first of two values wins.
    "urlencoded, escapes that are not UTF-8": (b"text=%FF%E9+a%2Bb", URLENCODED["Content-Type"], b"%FF%E9 a+b"),
    "urlencoded, broken escapes": (b"text=%zz%", URLENCODED["Content-Type"], b"%zz%"),
    "urlencoded, escaped key": (b"te%78t=hi", URLENCODED["Content-Type"], b"hi"),
    "urlencoded, the key twice": (b"text=a&text=b", URLENCODED["Content-Type"], b"a"),
    # A body that isn't UTF-8, or malformed multipart, is read as an empty form.
    "urlencoded, a raw 0xFF byte": (b"text=caf\xff", URLENCODED["Content-Type"], None),
    "multipart, no closing boundary": (part(TEXT_FIELD, b"hello"), MULTIPART, None),
    "multipart, no boundary parameter": (part(TEXT_FIELD, b"hello") + END, "multipart/form-data", None),
    "multipart, a part without Content-Disposition": (part(NO_DISPOSITION, b"ignored") + part(TEXT_FIELD, b"hello") + END,
                                                      MULTIPART, None),
    # Werkzeug accepts LF or CR alone as a line break, joins continued header lines, and drops the whole form when a
    # part's headers aren't UTF-8. The API ports its parser (phishdet.web.multipart), so both apps read these alike.
    "multipart, LF line breaks": (part(TEXT_FIELD, b"hello").replace(b"\r\n", b"\n") + END.replace(b"\r\n", b"\n"),
                                  MULTIPART, b"hello"),
    "multipart, CR line breaks": (part(TEXT_FIELD, b"hello").replace(b"\r\n", b"\r") + END.replace(b"\r\n", b"\r"),
                                  MULTIPART, b"hello"),
    "multipart, a continued header line": (part(b'Content-Disposition: form-data;\r\n name="text"', b"hello") + END,
                                           MULTIPART, b"hello"),
    "multipart, a header that isn't UTF-8": (part(TEXT_FIELD + b'; x="\xff"', b"hello") + END, MULTIPART, None),
    # request.files.get("email") is the FIRST email file; with an empty file name it is false, so the text field wins.
    "multipart, two email files, the first without a file name": (
        part(b'Content-Disposition: form-data; name="email"; filename=""', b"ignored")
        + part(b'Content-Disposition: form-data; name="email"; filename="m.eml"', b"From: a@example.org\r\n\r\nhi")
        + part(TEXT_FIELD, b"hello") + END, MULTIPART, b"hello"),
}  # fmt: skip


@pytest.mark.parametrize("case", BYTE_RULES.keys())
def test_the_byte_rules_of_a_field(case):
    body, content_type, scanned = BYTE_RULES[case]
    response = request("POST", "/api/scan", body, {"Content-Type": content_type})
    if scanned is None:
        assert (response.status, response.json()) == (400, {"error": EMPTY_INPUT_ERROR})
    else:
        assert response.status == 200 and response.json()["input_type"] == "body_only"
        assert response.json()["email_sha256"] == sha(scanned)
    assert_security_headers(response)


def test_a_text_part_of_500000_invalid_bytes_triples_when_decoded():
    # Each 0xFF becomes U+FFFD, three bytes in UTF-8: 1.5 MB to analyse, from a field within the 500,000-byte limit.
    body, content_type = multipart([("text", b"\xff" * 500_000, None)])
    response = request("POST", "/api/scan", body, {"Content-Type": content_type})
    assert response.status == 200 and response.json()["email_sha256"] == sha("\ufffd".encode() * 500_000)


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


@pytest.mark.parametrize(("query", "rows"), [("limit=%G", 20), ("x=%G&limit=7", 7), ("limit=%FF", 20)])
def test_history_limit_with_a_bad_escape(at_least_101_rows, query, rows):
    # Werkzeug keeps a bad escape as text, so int() fails quietly and the limit is the default. Tomcat's parameter
    # parser would refuse the whole query; the API reads the raw query string as Werkzeug does.
    response = request("GET", "/api/history?" + query)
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


def test_results_have_the_detector_fields_with_their_types(kind):
    body = scan_file((SAMPLES / "phishing_spoofed_bank.eml").read_bytes()).json()
    assert body["input_type"] == "email" and body["history_status"] in {"ok", "unavailable", "skipped"}
    assert type(body["score"]) is int and type(body["cached"]) is bool
    assert isinstance(body["indicators"], list) and all(isinstance(note, str) for note in body["notes"])


# --- the HTTP layer around the form parser (gunicorn and Werkzeug on Flask, Tomcat and the API's own code on Java) ---

TARGET_HOST = TARGET.netloc
FORM_BODY = b'--b\r\nContent-Disposition: form-data; name="text"\r\n\r\nhello\r\n--b--\r\n'


def _scan_head(*headers: str, auth: str | None = AUTH) -> list[str]:
    return ["POST /api/scan HTTP/1.1", f"Host: {TARGET_HOST}", *([f"Authorization: {auth}"] if auth else []), *headers]


def test_a_repeated_single_value_header_is_400_before_auth():
    # gunicorn refuses a second Content-Type, Host or Content-Length before the app runs; on the API, its outermost
    # filter refuses a second Content-Type, and Tomcat a second Host or Content-Length.
    for auth in (AUTH, None):
        response = raw_bytes(_scan_head("Content-Type: multipart/form-data; boundary=b", "Content-Type: text/plain",
                                         f"Content-Length: {len(FORM_BODY)}", auth=auth), FORM_BODY)
        assert response is not None and response.status == 400, auth
    response = raw_bytes(["GET /healthz HTTP/1.1", f"Host: {TARGET_HOST}", "Host: other.example"])
    assert response is not None and response.status == 400
    response = raw_bytes(_scan_head("Content-Type: multipart/form-data; boundary=b", f"Content-Length: {len(FORM_BODY)}",
                                    f"Content-Length: {len(FORM_BODY)}"), FORM_BODY)
    assert response is not None and response.status == 400


@pytest.mark.parametrize(("auth", "flask_status"), [(AUTH, 200), (None, 401)], ids=["login", "no login"])
def test_a_raw_pipe_in_the_query(at_least_101_rows, auth, flask_status):
    # "|" must be percent-encoded in a URL. gunicorn passes it on, and the Flask app answers as for any limit that isn't
    # a number. Tomcat refuses the request line with its own page, before any filter of the app runs (difference 21).
    head = ["GET /api/history?limit=7|8 HTTP/1.1", f"Host: {TARGET_HOST}", *([f"Authorization: {auth}"] if auth else [])]
    response = raw_bytes(head)
    assert response is not None
    if KIND == "legacy":
        assert response.status == flask_status
        if auth is None:
            assert response.json() == UNAUTHORIZED
        else:
            assert len(response.json()["scans"]) == 20  # the default
        assert_security_headers(response)
    else:
        assert response.status == 400 and response.header("Content-Type").startswith("text/html")
        assert response.header("X-Request-Id") is None and response.header("Content-Security-Policy") is None
        assert b"7|8" not in response.body and b"Tomcat" not in response.body  # nothing of the request, no server name
    escaped = request("GET", "/api/history?limit=7%7C8", auth=auth)  # percent-encoded, both apps answer alike
    assert escaped.status == flask_status


@pytest.mark.parametrize("framing", ["a chunk size that isn't hex", "a chunk without its CRLF"])
def test_a_broken_chunked_body_is_400(framing):
    # Werkzeug turns the server's read error into ClientDisconnected, a 400; the API does the same, as JSON
    # (difference 1).
    first, rest = FORM_BODY[:16], FORM_BODY[16:]
    if framing == "a chunk size that isn't hex":
        body = b"10\r\n" + first + b"\r\nzz\r\n" + rest + b"\r\n0\r\n\r\n"
    else:
        body = b"10\r\n" + first + b"XX" + rest
    response = raw_bytes(_scan_head("Content-Type: multipart/form-data; boundary=b", "Transfer-Encoding: chunked"), body)
    assert response is not None
    assert_error_body(response, 400)


# The HTTP servers differ here (gunicorn on Flask, Tomcat on Java), and the app can't change it: Tomcat answers a
# failed body read with 400 itself, and it drops a Content-Length that comes with Transfer-Encoding: chunked before
# any filter runs (differences 18 and 19). Observed on both on 2026-12-18.
SERVER_LAYER = {
    "cut short": {"legacy": 200, "java": 400},  # gunicorn ends the body quietly; Werkzeug parses what came
    "chunked and Content-Length": {"legacy": 400, "java": 200},  # gunicorn refuses it; Tomcat reads the chunks
}


@pytest.mark.parametrize("content_type, body", [("multipart/form-data; boundary=b", FORM_BODY),
                                                ("application/x-www-form-urlencoded", b"text=hello")])
def test_a_body_shorter_than_its_content_length(content_type, body):
    # The client announces 50 bytes more than it sends and stops sending (it shuts its side of the connection).
    response = raw_bytes(_scan_head(f"Content-Type: {content_type}", f"Content-Length: {len(body) + 50}"), body,
                         half_close=True)
    assert response is not None and response.status == SERVER_LAYER["cut short"][KIND]
    if response.status == 200:
        assert response.json()["email_sha256"] == sha(b"hello")


def test_after_chunked_with_a_content_length_the_connection_is_closed():
    # Both framings at once is the classic request-smuggling shape. RFC 9112 6.1 allows reading it by
    # Transfer-Encoding, but the server must close the connection after its answer: a second request sent behind it on
    # the same connection must never be answered (gunicorn refuses the first and closes too). Content-Length 5 is
    # shorter than the chunks: a server that read by it would take the rest as a second request and answer twice.
    chunked = f"{len(FORM_BODY):x}\r\n".encode() + FORM_BODY + b"\r\n0\r\n\r\n"
    first = "\r\n".join(_scan_head("Content-Type: multipart/form-data; boundary=b", "Transfer-Encoding: chunked",
                                    "Content-Length: 5")) + "\r\n\r\n"
    second = f"GET /healthz HTTP/1.1\r\nHost: {TARGET_HOST}\r\n\r\n"
    sock = socket.create_connection((TARGET.hostname, TARGET.port or 80), timeout=10)
    try:
        sock.sendall(first.encode("latin-1") + chunked + second.encode("latin-1"))
        received = b""
        while chunk := sock.recv(65536):  # a timeout here means the server kept the connection open
            received += chunk
    finally:
        sock.close()
    answers = re.findall(rb"^HTTP/1\.[01] (\d{3})", received, re.MULTILINE)
    assert answers == [str(SERVER_LAYER["chunked and Content-Length"][KIND]).encode()], received[:300]


def test_transfer_encoding_chunked_with_a_content_length():
    # Content-Length 5 is shorter than the chunks, so only a server that reads the chunks gets the whole form ("hello");
    # one that read 5 bytes would get no form at all (400).
    chunked = f"{len(FORM_BODY):x}\r\n".encode() + FORM_BODY + b"\r\n0\r\n\r\n"
    response = raw_bytes(_scan_head("Content-Type: multipart/form-data; boundary=b", "Transfer-Encoding: chunked",
                                    "Content-Length: 5"), chunked)
    assert response is not None and response.status == SERVER_LAYER["chunked and Content-Length"][KIND]
    if response.status == 200:
        assert response.json()["email_sha256"] == sha(b"hello")
