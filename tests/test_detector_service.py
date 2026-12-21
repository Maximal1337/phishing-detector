"""The detector service (detector_service/): every endpoint and error, and that /verdict(/analysis(raw)) is exactly
what the web app computes with analyze_static() and finish() for the same history fact."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

import pytest

from detector_service import MAX_BODY_BYTES, create_app
from helpers import make_email, nested_email
from phishing_detector.checks.history import TRUSTED_SIGNALS
from phishing_detector.scoring import analyze_static, finish
from phishing_detector.version import rules_version

SAMPLES = sorted((Path(__file__).resolve().parent.parent / "samples").iterdir())
OCTET = {"Content-Type": "application/octet-stream"}


@pytest.fixture
def client():
    return create_app().test_client()


def _analysis(client, raw: bytes, **headers):
    return client.post("/internal/v1/analysis", data=raw, headers={**OCTET, **headers})


def _verdict(client, body):
    return client.post("/internal/v1/verdict", data=json.dumps(body), content_type="application/json")


class _Count:
    def __init__(self, n):
        self.n = n

    def count_trusted_flags(self, sender_domain, exclude_sha256):
        return self.n


class _Down:
    def count_trusted_flags(self, sender_domain, exclude_sha256):
        raise ConnectionError("database down")


# --- health and version ------------------------------------------------------------------------------------------


def test_healthz_and_version(client):
    assert client.get("/healthz").get_json() == {"status": "ok"}
    body = client.get("/internal/v1/version").get_json()
    assert body["rules_version"] == rules_version() and len(body["rules_version"]) == 12
    assert body["trusted_signals"] == list(TRUSTED_SIGNALS) == ["sender.lookalike_domain"]
    assert body["python"].startswith("3.")


def test_rules_version_changes_with_any_rule_file(tmp_path):
    import shutil

    from phishing_detector import version

    copy = tmp_path / "pd"
    shutil.copytree(version.PACKAGE, copy, ignore=shutil.ignore_patterns("__pycache__"))
    before = version.fingerprint(copy)
    assert before == version.rules_version() and len(before) == 12
    brands = copy / "data" / "brands.txt"
    brands.write_text(brands.read_text(encoding="utf-8") + "newbrand newbrand.test" + chr(10), encoding="utf-8")
    assert version.fingerprint(copy) != before


# --- /analysis ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", SAMPLES, ids=lambda p: p.name)
def test_analysis_is_analyze_static(client, path):
    raw = path.read_bytes()
    response = _analysis(client, raw)
    assert response.status_code == 200
    assert response.get_json() == {"rules_version": rules_version(), "static": analyze_static(raw).to_dict()}


def test_analysis_errors(client):
    raw = SAMPLES[0].read_bytes()
    assert client.post("/internal/v1/analysis", data=raw, content_type="text/plain").get_json() == {"error": "unsupported_media_type"}
    assert client.post("/internal/v1/analysis", data=raw, content_type="text/plain").status_code == 415
    for blank in (b"", b" \t\n\r\x0b\x0c"):  # Python's bytes.strip() set, as the web app's empty-input test
        response = _analysis(client, blank)
        assert (response.status_code, response.get_json()) == (400, {"error": "empty_input"})
    response = _analysis(client, b"x" * (MAX_BODY_BYTES + 1))
    assert (response.status_code, response.get_json()) == (413, {"error": "too_large"})
    assert _analysis(client, b"x" * MAX_BODY_BYTES).status_code == 200
    response = client.post("/internal/v1/verdict", data=b"x" * (MAX_BODY_BYTES + 1), content_type="application/json")
    assert (response.status_code, response.get_json()) == (413, {"error": "too_large"})  # the limit is global
    assert client.get("/internal/v1/analysis").status_code == 405
    assert client.get("/internal/v1/nope").get_json() == {"error": "not_found"}


def test_a_crash_in_the_rules_is_a_json_500_with_the_class_only(client, capsys):
    response = _analysis(client, nested_email())  # too deep for Python's email parser (README, known limitations)
    assert (response.status_code, response.get_json()) == (500, {"error": "analysis_failed", "error_class": "RecursionError"})
    failed = [json.loads(line) for line in capsys.readouterr().out.splitlines() if '"analysis_failed"' in line]
    assert failed and set(failed[0]) == {"event", "error", "request_id"} and failed[0]["error"] == "RecursionError"


def test_a_pasted_field_of_invalid_utf8_fits_once_decoded(client):
    # The API decodes a 500,000-byte multipart text field and encodes it again: each invalid byte becomes U+FFFD,
    # 3 bytes, so the detector gets up to 1,500,000 bytes, as the web app analyses them.
    raw = (b"\xff" * 500_000).decode("utf-8", "replace").encode("utf-8")
    assert len(raw) == 1_500_000 and len(raw) < MAX_BODY_BYTES
    response = _analysis(client, raw)
    assert response.status_code == 200
    assert response.get_json() == {"rules_version": rules_version(), "static": analyze_static(raw).to_dict()}


# --- /verdict ----------------------------------------------------------------------------------------------------

FACTS = {
    "ok0": ({"status": "ok", "trusted_flags": 0}, lambda: _Count(0)),
    "ok1": ({"status": "ok", "trusted_flags": 1}, lambda: _Count(1)),
    "ok5": ({"status": "ok", "trusted_flags": 5}, lambda: _Count(5)),
    "ok7": ({"status": "ok", "trusted_flags": 7}, lambda: _Count(7)),  # a mark of any length counts, as in the web app
    "unavailable": ({"status": "unavailable"}, lambda: _Down()),
    "skipped": ({"status": "skipped"}, lambda: None),
}


@pytest.mark.parametrize("fact", FACTS)
@pytest.mark.parametrize("path", SAMPLES, ids=lambda p: p.name)
def test_verdict_of_analysis_equals_finish_with_the_same_history(client, path, fact):
    raw = path.read_bytes()
    analysis = _analysis(client, raw).get_json()
    history, store = FACTS[fact]
    static = analyze_static(raw)
    response = _verdict(client, {**analysis, "facts": {"history": history}})
    if fact == "skipped" and static.input_type == "email" and static.sender_domain:
        assert (response.status_code, response.get_json()) == (422, {"error": "history_required"})
        return
    assert response.status_code == 200
    assert response.get_json() == {"rules_version": rules_version(), "result": finish(static, store()).to_dict()}


def test_no_address_in_what_the_api_caches_or_answers(client):
    # The API caches /analysis's `static` and answers with /verdict's `result`; the UI shows only fields of the answer.
    raw = make_email(to="bob@example.org", text="Verify: http://192.0.2.10/login?user=bob@example.org&u2=bob%40example.org" + chr(10))
    analysis = _analysis(client, raw).get_json()
    result = _verdict(client, {**analysis, "facts": {"history": {"status": "ok", "trusted_flags": 0}}}).get_json()["result"]
    assert "links.recipient_in_url" in [i["id"] for i in result["indicators"]]
    for text in (json.dumps(analysis["static"]), json.dumps(result)):
        assert "bob" not in text and "[address]" in text


def test_the_verdict_round_trip_flags_and_raises_as_the_web_app(client):
    raw = make_email(text="Please reply within 24 hours.\n")  # urgency only (10): an outage raises it to suspicious
    analysis = _analysis(client, raw).get_json()
    down = _verdict(client, {**analysis, "facts": {"history": {"status": "unavailable"}}}).get_json()["result"]
    assert (down["history_status"], down["raised_from"], down["verdict"]) == ("unavailable", "likely_legitimate", "suspicious")
    flagged = _verdict(client, {**analysis, "facts": {"history": {"status": "ok", "trusted_flags": 2}}}).get_json()["result"]
    assert "history.domain_flagged" in [i["id"] for i in flagged["indicators"]] and flagged["history_status"] == "ok"


def test_verdict_errors(client):
    analysis = _analysis(client, SAMPLES[0].read_bytes()).get_json()
    ok = {"history": {"status": "ok", "trusted_flags": 0}}
    response = _verdict(client, {**analysis, "rules_version": "000000000000", "facts": ok})
    assert (response.status_code, response.get_json()) == (409, {"error": "rules_version_mismatch", "rules_version": rules_version()})
    for static in ({}, {"input_type": "email"}, None, "text", {**analysis["static"], "findings": [{"id": "x"}]}):
        response = _verdict(client, {"rules_version": rules_version(), "static": static, "facts": ok})
        assert (response.status_code, response.get_json()) == (422, {"error": "bad_static"}), static
    for facts in (None, {}, {"history": "ok"}, {"history": {"status": "maybe"}}, {"history": {"status": "ok"}},
                  {"history": {"status": "ok", "trusted_flags": -1}}, {"history": {"status": "ok", "trusted_flags": True}},
                  {"history": {"status": "ok", "trusted_flags": "1"}}, {"history": {"status": "ok", "trusted_flags": 1.0}},
                  {"history": {"status": "ok", "trusted_flags": None}}):  # fmt: skip
        response = _verdict(client, {**analysis, "facts": facts})
        assert (response.status_code, response.get_json()) == (400, {"error": "bad_request"}), facts
    for count in (0, 6, 1000):  # any non-negative integer: the web app counts a reputation mark of any length
        response = _verdict(client, {**analysis, "facts": {"history": {"status": "ok", "trusted_flags": count}}})
        assert response.status_code == 200, count
    for body in (b"not json", b"[1, 2]", b""):
        response = client.post("/internal/v1/verdict", data=body, content_type="application/json")
        assert (response.status_code, response.get_json()) == (400, {"error": "bad_request"}), body


def test_static_json_of_a_1_mib_email_stays_well_below_the_request_limit(client):
    one_mib = 1024 * 1024  # the API's limit on an email file, the largest input that can be full of links
    links = "".join(f"Open http://192.0.2.{i % 250}/a{i}?u=x and http://login-{i}.example.test/verify now.\n" for i in range(13000))
    raw = make_email(text=links)[:one_mib]
    assert len(raw) == one_mib
    size = len(_analysis(client, raw).get_data())
    print(f"static JSON of a 1 MiB email with about 25,000 links: {size} B")
    assert size < one_mib // 4 < MAX_BODY_BYTES


# --- logs ----------------------------------------------------------------------------------------------------------


def test_log_lines_are_json_without_email_content(client, capsys):
    raw = (Path(__file__).resolve().parent.parent / "samples" / "phishing_spoofed_bank.eml").read_bytes()
    analysis = _analysis(client, raw, **{"X-Request-Id": "abc-123"}).get_json()
    _verdict(client, {**analysis, "facts": {"history": {"status": "ok", "trusted_flags": 0}}})
    _analysis(client, raw, **{"X-Request-Id": "bad id with spaces"})
    # A trailing newline doesn't pass either (the whole value must match). The test client refuses a newline in a
    # header, so the value goes into the WSGI environment directly.
    client.post("/internal/v1/analysis", data=raw, headers=OCTET, environ_overrides={"HTTP_X_REQUEST_ID": "abc\n"})
    client.get("/healthz")
    out = capsys.readouterr().out
    lines = [json.loads(line) for line in out.splitlines()]
    assert [line["event"] for line in lines] == ["detector_request"] * 4  # a healthy /healthz isn't logged
    assert lines[0]["request_id"] == "abc-123"
    assert re.fullmatch("[0-9a-f]{32}", lines[2]["request_id"]) and re.fullmatch("[0-9a-f]{32}", lines[3]["request_id"])
    assert set(lines[0]) == {"event", "request_id", "path", "status", "duration_ms", "rules_version"}
    for phrase in ("unusual sign-in", "examp1ebank", "203.0.113", "Subject"):
        assert phrase not in out


def test_gunicorn_settings_and_json_log_lines():
    from detector_service import gunicorn_conf

    assert (gunicorn_conf.worker_class, gunicorn_conf.timeout, gunicorn_conf.bind) == ("sync", 10, "0.0.0.0:8080")
    assert gunicorn_conf.control_socket_disable is True and gunicorn_conf.worker_tmp_dir == "/tmp"
    record = logging.LogRecord("gunicorn.error", logging.ERROR, __file__, 1, "Worker timeout (pid:%s)", (7,), None)
    assert json.loads(gunicorn_conf.JsonFormatter().format(record)) == {"event": "gunicorn", "level": "error", "message": "Worker timeout (pid:7)"}
