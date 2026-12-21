"""The detector as an internal HTTP service: the Java API calls it for the analysis and the verdict (phase 1).

    POST /internal/v1/analysis  the raw email bytes (application/octet-stream) -> {"rules_version", "static"}
    POST /internal/v1/verdict   {"rules_version", "static", "facts": {"history": H}} -> {"rules_version", "result"}
                                H: {"status": "ok", "trusted_flags": n} (any integer n >= 0) | {"status": "unavailable"}
                                   | {"status": "skipped"}
    GET  /internal/v1/version   {"rules_version", "trusted_signals", "python"}
    GET  /healthz               {"status": "ok"}

It wraps the split the web app already uses: analyze_static() (what depends on the email alone, cacheable by its
SHA-256) and finish() (the history check and the score, on every request). Python stays the only source of the rules,
the weights and the thresholds; the API passes the JSON through untouched. The poisoning rule is here and in the
database's `trusted` column; "trusted_signals" is for the API's memory store and for a starting API of an older version.

The service has no database, cache, secrets or network egress. Errors are {"error": code[, "error_class": name]} and
never contain email content; log lines carry ids, codes, durations and class names only.
"""

from __future__ import annotations

import json
import platform
import re
import sys
import threading
import time
import uuid

from flask import Flask, g, jsonify, request

from phishing_detector.checks.history import TRUSTED_SIGNALS
from phishing_detector.models import StaticAnalysis
from phishing_detector.scoring import analyze_static, finish
from phishing_detector.version import rules_version as current_rules_version

# The request limit, for both POST routes. The API sends at most a 1 MiB email, except for a pasted multipart text
# field: up to 500,000 bytes, but each invalid UTF-8 byte comes back as U+FFFD (3 bytes) once decoded, so up to
# 1,500,000 bytes, as the web app analyses it. 2 MiB covers that with a margin. /verdict's body is the static JSON,
# far below either limit.
MAX_BODY_BYTES = 2 * 1024 * 1024
# The whole value must match (fullmatch): a trailing newline is not part of an id.
REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")

_log_lock = threading.Lock()


def log_event(event: str, **fields) -> None:
    """Writes one event as one JSON line on stdout, flushed at once; a lock keeps lines from two threads apart."""
    line = json.dumps({"event": event, **fields}, default=str) + "\n"
    with _log_lock:
        sys.stdout.write(line)
        sys.stdout.flush()


class _Flags:
    """The history fact as the API computed it: the store answers with that count."""

    def __init__(self, count: int) -> None:
        self.count = count

    def count_trusted_flags(self, sender_domain: str, exclude_sha256: str) -> int:
        return self.count


class _Unavailable:
    """The API couldn't read the history: finish() reports it unavailable and raises the verdict where needed."""

    def count_trusted_flags(self, sender_domain: str, exclude_sha256: str) -> int:
        raise ConnectionError("history unavailable")


class ApiError(Exception):
    def __init__(self, status: int, code: str, **extra) -> None:
        super().__init__(code)
        self.status, self.code, self.extra = status, code, extra


def history_store(facts, static: StaticAnalysis):
    """The HistoryStore for finish() from the API's history fact, or None for 'skipped'."""
    if not isinstance(facts, dict) or not isinstance(facts.get("history"), dict):
        raise ApiError(400, "bad_request")
    history = facts["history"]
    status = history.get("status")
    if status == "ok":
        count = history.get("trusted_flags")
        # Any count, as the web app reads a reputation mark of any length; not a bool, a float or a negative number.
        if type(count) is not int or count < 0:
            raise ApiError(400, "bad_request")
        return _Flags(count)
    if status == "unavailable":
        return _Unavailable()
    if status == "skipped":
        # The web path always checks the history of an email with a sender domain: "skipped" there would hide it.
        if static.input_type == "email" and static.sender_domain:
            raise ApiError(422, "history_required")
        return None
    raise ApiError(400, "bad_request")


def create_app(*, rules_version: str | None = None) -> Flask:
    rules_version = rules_version or current_rules_version()
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES

    @app.before_request
    def start():
        given = request.headers.get("X-Request-Id", "")
        g.request_id = given if REQUEST_ID.fullmatch(given) else uuid.uuid4().hex
        g.started = time.perf_counter()

    @app.after_request
    def log_request(response):
        if request.path == "/healthz" and response.status_code == 200:
            return response  # Docker's health check asks every few seconds
        log_event("detector_request", request_id=g.get("request_id"), path=request.path, status=response.status_code,
                  duration_ms=round((time.perf_counter() - g.get("started", time.perf_counter())) * 1000, 1),
                  rules_version=rules_version)  # fmt: skip
        return response

    @app.errorhandler(ApiError)
    def api_error(error: ApiError):
        return jsonify(error=error.code, **error.extra), error.status

    @app.errorhandler(400)
    def bad_request(_error):
        return jsonify(error="bad_request"), 400

    @app.errorhandler(404)
    def not_found(_error):
        return jsonify(error="not_found"), 404

    @app.errorhandler(405)
    def method_not_allowed(_error):
        return jsonify(error="method_not_allowed"), 405

    @app.errorhandler(413)
    def too_large(_error):
        return jsonify(error="too_large"), 413

    @app.errorhandler(500)
    def internal(_error):
        return jsonify(error="internal_error"), 500

    def failed(exc: Exception):
        log_event("analysis_failed", error=type(exc).__name__, request_id=g.get("request_id"))
        return jsonify(error="analysis_failed", error_class=type(exc).__name__), 500

    @app.get("/healthz")
    def healthz():
        return jsonify(status="ok")

    @app.get("/internal/v1/version")
    def version():
        return jsonify(rules_version=rules_version, trusted_signals=list(TRUSTED_SIGNALS), python=platform.python_version())

    @app.post("/internal/v1/analysis")
    def analysis():
        if request.mimetype != "application/octet-stream":
            raise ApiError(415, "unsupported_media_type")
        raw = request.get_data(cache=False)
        if not raw.strip():  # the same test as the web app: only whitespace is no input
            raise ApiError(400, "empty_input")
        try:
            static = analyze_static(raw)
        except Exception as exc:  # e.g. the RecursionError of a mail nested too deeply
            return failed(exc)
        return jsonify(rules_version=rules_version, static=static.to_dict())

    @app.post("/internal/v1/verdict")
    def verdict():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            raise ApiError(400, "bad_request")
        if body.get("rules_version") != rules_version:
            # Another detector version made the static part (a rollout): its indicator ids may be unknown here.
            raise ApiError(409, "rules_version_mismatch", rules_version=rules_version)
        try:
            static = StaticAnalysis.from_dict(body.get("static"))
        except (KeyError, TypeError, AttributeError, ValueError):
            raise ApiError(422, "bad_static") from None
        store = history_store(body.get("facts"), static)
        try:
            result = finish(static, store).to_dict()
        except Exception as exc:
            return failed(exc)
        return jsonify(rules_version=rules_version, result=result)

    return app
