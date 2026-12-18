"""backend/src/test/resources/phishdet/web/multipart/werkzeug-cases.json holds what Werkzeug 3.1.9 (main's lock) does
with each multipart case, and the Java form parser is tested against it. scripts/make_multipart_cases.py writes it.
This test runs the generator again in memory and fails if the committed file differs, so the file can't drift from
the real Werkzeug or from the generator.

It needs backend/ and Werkzeug: CI's tests job and a host checkout have both. The test runner image copies only the
Python code (no backend/), so there it is skipped."""

from __future__ import annotations

import importlib.util
import json
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / "backend" / "src" / "test" / "resources" / "phishdet" / "web" / "multipart" / "werkzeug-cases.json"

if not (ROOT / "backend").is_dir():
    pytest.skip("backend/ is not in this checkout (the test runner image has no backend/)", allow_module_level=True)
pytest.importorskip("werkzeug", reason="Werkzeug is not installed (main's requirements.lock has it)")

spec = importlib.util.spec_from_file_location("make_multipart_cases", ROOT / "scripts" / "make_multipart_cases.py")
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)

REGENERATE = "regenerate it with: python scripts/make_multipart_cases.py"


def committed() -> dict:
    return json.loads(CASES.read_text(encoding="ascii"))


def test_the_committed_cases_are_what_werkzeug_gives():
    assert CASES.exists(), f"{CASES.relative_to(ROOT)} is missing; {REGENERATE}"
    expected = generator.render()
    actual = CASES.read_bytes()
    if actual == expected.encode("ascii"):
        return
    old = {case["name"]: case for case in json.loads(actual)["cases"]}
    new = {case["name"]: case for case in json.loads(expected)["cases"]}
    changed = [name for name in new if old.get(name) != new[name]] + [name for name in old if name not in new]
    pytest.fail(f"the case file differs from Werkzeug: {len(changed)} cases, e.g. {changed[:3]}; {REGENERATE}")


def test_the_cases_cover_every_outcome_and_reason():
    doc = committed()
    assert doc["werkzeug"] == generator.WERKZEUG
    assert doc["limits"] == generator.LIMITS
    cases = doc["cases"]
    names = [case["name"] for case in cases]
    assert len(names) == len(set(names)), "case names must be unique"
    hand_written = [case for case in cases if not case["name"].startswith("random ")]
    assert len(hand_written) >= 400
    assert len(cases) - len(hand_written) >= 300
    seen = Counter((case["outcome"], case["reason"]) for case in cases)
    for reason in ("content_length", "body", "buffer", "field", "parts"):
        assert seen["too_large", reason] > 0, f"no case is too large for reason {reason}"
    assert seen["form", None] > 0 and seen["invalid", None] > 0
    assert CASES.stat().st_size < 1_000_000, "the case file should stay well under 1 MB"


# Werkzeug behaviour that is easy to get wrong in a port, by case name: (outcome, reason or error, text field).
MISSING_DISPOSITION = "Missing Content-Disposition header"
PINNED = {
    "the closing boundary right after the blank line": ("form", None, ""),
    "the closing boundary right after the blank line, CR": ("form", None, ""),
    "read edge: a CR CR LF header end, 2 of its bytes before the edge": ("form", None, "\nhello"),
    "read edge: the first boundary, 9 of its bytes before the edge": ("form", None, "hello"),
    "VT after the opening boundary": ("form", None, "hello"),
    "FF after a boundary between two parts": ("form", None, "hello"),
    "NUL after the opening boundary is not whitespace": ("form", None, None),
    "VT before the header name": ("invalid", MISSING_DISPOSITION, None),
    "NEL inside a header line does not split it": ("invalid", MISSING_DISPOSITION, None),
    "a header name with U+017F (long s)": ("invalid", MISSING_DISPOSITION, None),
    "a cut 3-byte sequence at the end of a header line": (
        "invalid",
        "'utf-8' codec can't decode bytes in position 10-11: unexpected end of data",
        None,
    ),
    "a field value with a surrogate": ("form", None, "a\ufffd\ufffd\ufffdb"),
    "a preamble that never ends, 500,000 bytes": (
        "invalid",
        "Invalid form-data cannot parse beyond State.PREAMBLE",
        None,
    ),
    "a preamble that never ends, 500,001 bytes": ("too_large", "buffer", None),
    "a file of 700,000 bytes and an epilogue of 400,000 bytes, chunked": ("too_large", "body", None),
}


def test_the_pinned_werkzeug_behaviour_is_in_the_file():
    cases = {case["name"]: case for case in committed()["cases"]}
    for name, (outcome, detail, text) in PINNED.items():
        case = cases[name]
        assert case["outcome"] == outcome, name
        assert detail == (case["error"] if outcome == "invalid" else case["reason"]), name
        texts = [value for key, value in case["fields"] or [] if key == "text"]
        assert texts[:1] == ([] if text is None else [text]), name


def test_both_read_paths_run_and_must_agree(monkeypatch):
    assert not hasattr(generator._ReadOnlyBody(b""), "readinto"), "LimitedStream must take its read(n) path"
    case = generator.Case("a text field", generator.CT, generator.multipart(generator.field()))
    runs = iter([{"outcome": "form"}, {"outcome": "invalid"}])
    monkeypatch.setattr(generator, "_werkzeug_once", lambda case, stream: next(runs))
    with pytest.raises(RuntimeError, match="read"):
        generator.werkzeug_result(case)


def test_each_case_has_exactly_the_keys_of_its_outcome():
    for case in committed()["cases"]:
        outcome = case["outcome"]
        assert (case["fields"] is not None) == (case["files"] is not None) == (outcome == "form"), case["name"]
        assert (case["error"] is not None) == (outcome == "invalid"), case["name"]
        assert (case["reason"] is not None) == (outcome == "too_large"), case["name"]
        if case["reason"] != "field":
            assert case["field"] is None, case["name"]
