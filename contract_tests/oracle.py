"""What the API must answer to the scan sequence of scenarios.py: the detector library with its own history in
memory, instead of a second app to compare with. test_differential.py compares the API's recordings with it.

It answers each step as the API does: the result with `cached` (true when the same bytes were scanned before and a
cache is used), a 500 with the API's JSON error when the detector fails, and after the last step the history,
newest first, as OLGA sees it, who makes every scan. The API reads at most FLAG_SHAS earlier flags of a domain and
the library counts them all: the two agree only while no step has more, so a sequence with more is refused here.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from conftest import OLGA
from phishing_detector.checks.history import InMemoryHistory
from phishing_detector.scoring import analyze
from scenarios import sequence

FLAG_SHAS = 5  # the earlier flags of a domain that the API reads
ANALYSIS_FAILED = {"error": "the analysis failed"}


def recording(cache: bool) -> dict:
    """The recording test_differential.py would make of an API that answers as it must (without its times)."""
    history = InMemoryHistory()
    steps, rows, seen = [], [], set()
    for step in sequence():
        try:
            result = analyze(step.data, history)
        except Exception:  # the detector failed: the API answers 500, and nothing is stored
            steps.append({"step": step.name, "status": 500, "json": ANALYSIS_FAILED, "content_type": "application/json"})
            continue
        earlier = history.count_trusted_flags(result.sender_domain, result.email_sha256) if result.sender_domain else 0
        assert earlier <= FLAG_SHAS, f"{step.name}: {earlier} earlier flags, but the API reads at most {FLAG_SHAS}"
        body = {**result.to_dict(), "cached": cache and result.email_sha256 in seen}
        steps.append({"step": step.name, "status": 200, "json": json.loads(json.dumps(body)), "content_type": "application/json"})
        history.record(result)
        seen.add(result.email_sha256)
        rows.append({"scanned_at": datetime.now(timezone.utc).isoformat(), "email_sha256": result.email_sha256,
                     "sender_domain": result.sender_domain, "verdict": result.verdict, "score": result.score,
                     "signals": [s["id"] for s in result.signals()], "scanned_by": OLGA.split("@")[0]})  # fmt: skip
    return {"steps": steps, "history_status": 200, "history": {"scans": rows[::-1][:100]}}
