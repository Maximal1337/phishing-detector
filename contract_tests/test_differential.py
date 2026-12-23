"""The differential run: the scan sequence (scenarios.py) against the API, each time from an empty database and cache,
recorded to RESULTS_DIR; then the recordings are compared. scripts/contract.sh resets the stack between the phases (no
test here touches docker).

    DIFF_PHASE=record  DIFF_LABEL=<label>             replay the sequence against TARGET_URL into <label>.json
                       DIFF_NEIGHBOUR=1               another organisation scans every step before and in between
    DIFF_PHASE=compare DIFF_A=<label> DIFF_B=<label>  every step's status and parsed JSON equal, the history equal

The labels `oracle` and `oracle-nocache` are not recorded: oracle.py says what the API must answer, with and without
the cache.
    DIFF_PHASE=verdicts DIFF_A=<label> DIFF_B=<label> the same (verdict, score, flagged) per step (cache vs no cache)

The history's scanned_at is the time of each run: only its order is compared.

The record phase also checks every answer's security headers, which steps the history flags, and the cache: a run whose label ends in "nocache"
must never be served from the cache, and in a run with the cache the "repeat" steps must be.
"""

from __future__ import annotations

import json
import os
from datetime import datetime

import pytest

from conftest import DEFAULT, GUS, RESULTS, SECURITY_HEADERS, request, sign_in
from scenarios import FLAGGED_STEPS, sequence

PHASE = os.environ.get("DIFF_PHASE")
pytestmark = pytest.mark.skipif(not PHASE, reason="run by scripts/contract.sh with DIFF_PHASE set")


def _record_step(step, browser=DEFAULT) -> dict:
    from conftest import multipart

    if step.field == "email":
        body, content_type = multipart([("email", step.data, "mail.eml")])
    else:
        body, content_type = multipart([("text", step.data, None)])
    response = request("POST", "/api/scan", body, {"Content-Type": content_type}, browser)
    is_json = (response.header("Content-Type") or "").startswith("application/json")
    headers = all(response.header(name) == value for name, value in SECURITY_HEADERS.items())
    headers = headers and bool(response.header("X-Request-Id"))
    return {"step": step.name, "status": response.status, "json": response.json() if is_json else None,
            "content_type": (response.header("Content-Type") or "").split(";")[0], "security_headers": headers}  # fmt: skip


@pytest.mark.skipif(PHASE != "record", reason="record phase only")
def test_record():
    label = os.environ["DIFF_LABEL"]
    neighbour = sign_in(GUS) if os.environ.get("DIFF_NEIGHBOUR") else None
    for step in sequence() if neighbour else ():
        _record_step(step, neighbour)
    steps = []
    for step in sequence():
        steps.append(_record_step(step))
        if neighbour:
            _record_step(step, neighbour)
    history = request("GET", "/api/history?limit=100")
    recording = {"steps": steps, "history_status": history.status, "history": history.json()}
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"{label}.json").write_text(json.dumps(recording, indent=1, sort_keys=True), encoding="utf-8")
    statuses = sorted({s["status"] for s in steps})
    answered = [s for s in steps if s["status"] == 200]
    hits = [s["step"] for s in answered if s["json"]["cached"]]
    print(f"recorded {len(steps)} steps for {label}; statuses {statuses}; {len(hits)} from the cache")
    assert history.status == 200 and len(history.json()["scans"]) == len(answered)
    assert not [s["step"] for s in steps if not s["security_headers"]], "answers without the security headers"
    assert {s["step"] for s in answered if _flagged(s["json"])} == FLAGGED_STEPS
    if label.endswith("nocache"):
        assert not hits, "a run without CACHE_URL was served from a cache"
    else:
        repeats = [s["step"] for s in answered if s["step"].startswith("repeat")]
        assert repeats and set(repeats) <= set(hits), "a repeat was not served from the cache"


def _load(label: str) -> dict:
    if label in ("oracle", "oracle-nocache"):
        from oracle import recording

        return recording(cache=label == "oracle")
    return json.loads((RESULTS / f"{label}.json").read_text(encoding="utf-8"))


def _flagged(body) -> bool:
    return "history.domain_flagged" in [i["id"] for i in body["indicators"]]


def _history_rows(recording: dict) -> list[dict]:
    rows = recording["history"]["scans"]
    for row in rows:  # each run has its own times: compare that they are instants in order, not their values
        datetime.fromisoformat(row["scanned_at"])
    assert [r["scanned_at"] for r in rows] == sorted((r["scanned_at"] for r in rows), reverse=True)
    return [{k: v for k, v in r.items() if k != "scanned_at"} for r in rows]


@pytest.mark.skipif(PHASE != "compare", reason="compare phase only")
def test_compare():
    a, b = _load(os.environ["DIFF_A"]), _load(os.environ["DIFF_B"])
    assert len(a["steps"]) == len(b["steps"])
    differences = []
    for x, y in zip(a["steps"], b["steps"], strict=True):
        assert x["step"] == y["step"]
        if x["status"] != y["status"]:
            differences.append(f"{x['step']}: status {x['status']} != {y['status']}")
        elif x["json"] is None or y["json"] is None:
            differences.append(f"{x['step']}: non-JSON {x['content_type']} / {y['content_type']}")
        elif x["json"] != y["json"]:
            keys = sorted(k for k in set(x["json"]) | set(y["json"]) if x["json"].get(k) != y["json"].get(k))
            differences.append(f"{x['step']}: JSON differs in {keys}")
    if _history_rows(a) != _history_rows(b):
        differences.append("history differs")
    steps = len(a["steps"])
    print(f"{steps} steps compared ({os.environ['DIFF_A']} against {os.environ['DIFF_B']}): {len(differences)} differences")
    for line in differences:
        print("  " + line)
    assert not differences


@pytest.mark.skipif(PHASE != "verdicts", reason="verdicts phase only")
def test_same_verdicts_with_and_without_the_cache():
    a, b = _load(os.environ["DIFF_A"]), _load(os.environ["DIFF_B"])
    def verdicts(recording):
        return [(s["step"], s["status"], *((s["json"]["verdict"], s["json"]["score"], _flagged(s["json"])) if s["status"] == 200 else ()))
                for s in recording["steps"]]  # fmt: skip
    va, vb = verdicts(a), verdicts(b)
    differing = [(x, y) for x, y in zip(va, vb, strict=True) if x != y]
    flagged = sum(1 for v in va if len(v) == 5 and v[4])
    print(f"{len(va)} steps: {len(differing)} differ in (status, verdict, score, flagged); {flagged} flagged by the history")
    for x, y in differing:
        print(f"  {x} != {y}")
    assert not differing and flagged
