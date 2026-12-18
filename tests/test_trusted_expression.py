"""The poisoning rule in the Java stack's schema is Python's: the generated column `trusted` that the Flyway migration
V1 creates must name the detector's TRUSTED_SIGNALS, in order, with the web app's own SQL expression. Changing
TRUSTED_SIGNALS without a new migration fails here."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from detector_service import create_app
from phishing_detector.checks.history import TRUSTED_SIGNALS
from webapp.storage import TRUSTED_EXPRESSION

V1 = Path(__file__).resolve().parent.parent / "backend" / "src" / "main" / "resources" / "db" / "migration" / "V1__scans.sql"

# The test runner image holds only the Python code, not backend/; CI's tests job and a host checkout run these tests.
if not V1.is_file():
    pytest.skip("backend/ is not in this checkout or image", allow_module_level=True)


def _normalised(text: str) -> str:
    return " ".join(text.split())


def _generated_expression() -> str:
    match = re.search(r"\btrusted\s+boolean\s+GENERATED\s+ALWAYS\s+AS\s*\((.*?)\)\s*STORED", V1.read_text(encoding="utf-8"), re.S)
    assert match, "V1 has no generated column `trusted`"
    return match.group(1)


def test_v1s_signal_ids_are_the_detectors_trusted_signals_in_order():
    ids = re.findall(r'"id"\s*:\s*"([^"]*)"', _generated_expression())
    assert ids == list(TRUSTED_SIGNALS)
    assert ids == create_app().test_client().get("/internal/v1/version").get_json()["trusted_signals"]


def test_v1s_expression_is_the_web_apps():
    assert _normalised(TRUSTED_EXPRESSION) in _normalised(V1.read_text(encoding="utf-8"))
    assert _normalised(_generated_expression()) == _normalised(TRUSTED_EXPRESSION)
