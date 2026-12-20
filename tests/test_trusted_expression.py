"""The poisoning rule in the Java stack's schema is Python's: the generated column `trusted`, as the Flyway migration V4
leaves it, has the web app's own SQL expression, with the detector's TRUSTED_SIGNALS and score. Changing the rule
without a new migration fails here."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from detector_service import create_app
from phishing_detector.checks.history import FLAG_SCORE, TRUSTED_SIGNALS
from webapp.storage import TRUSTED_EXPRESSION

MIGRATIONS = Path(__file__).resolve().parent.parent / "backend" / "src" / "main" / "resources" / "db" / "migration"
V4 = MIGRATIONS / "V4__lookalike_flags_only.sql"

# The test runner image holds only the Python code, not backend/; CI's tests job and a host checkout run these tests.
if not V4.is_file():
    pytest.skip("backend/ is not in this checkout or image", allow_module_level=True)


def _normalised(text: str) -> str:
    return " ".join(text.split())


def _expression() -> str:
    match = re.search(r"ALTER COLUMN trusted SET EXPRESSION AS \((.*?)\n\);", V4.read_text(encoding="utf-8"), re.S)
    assert match, "V4 does not set the expression of `trusted`"
    return match.group(1)


def test_v4_names_the_detectors_trusted_signals_and_score():
    *trusted, flagged = re.findall(r'"id":"([^"]*)"', _expression())
    assert trusted == list(TRUSTED_SIGNALS) and flagged == "history.domain_flagged"
    assert trusted == create_app().test_client().get("/internal/v1/version").get_json()["trusted_signals"]
    assert re.findall(r"score >= (\d+)", _expression()) == [str(FLAG_SCORE)]


def test_v4s_expression_is_the_web_apps():
    assert _normalised(_expression()) == _normalised(TRUSTED_EXPRESSION)
