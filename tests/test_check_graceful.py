"""A scan seen by either service must have a successful client result."""

import io
import json
import sys

import pytest

from contract_tests import check_graceful


def check(tmp_path, monkeypatch, extra=(), failed=()):
    record = {"completed": ["gs-0-0"], "failed": failed}
    (tmp_path / "graceful.json").write_text(json.dumps(record), encoding="utf-8")
    monkeypatch.setenv("RESULTS_DIR", str(tmp_path))
    events = [
        {"event": "request", "request_id": "gs-0-0", "status": 200},
        {"event": "detector_request", "request_id": "gs-0-0"},
        *extra,
    ]
    monkeypatch.setattr(sys, "stdin", io.StringIO("\n".join(map(json.dumps, events))))
    return check_graceful.main()


@pytest.mark.parametrize("event", ["request", "detector_request"])
def test_missing_client_result_is_a_failure(tmp_path, monkeypatch, event):
    assert check(tmp_path, monkeypatch, [{"event": event, "request_id": "gs-1-0", "status": 200}]) == 1


def test_connection_reset_before_reaching_api_is_allowed(tmp_path, monkeypatch):
    assert check(tmp_path, monkeypatch, failed=[["gs-1-0", "ConnectionResetError"]]) == 0


def test_reset_after_reaching_api_fails(tmp_path, monkeypatch):
    event = {"event": "request", "request_id": "gs-1-0", "status": 503}
    assert check(tmp_path, monkeypatch, [event], [["gs-1-0", "ConnectionResetError"]]) == 1
