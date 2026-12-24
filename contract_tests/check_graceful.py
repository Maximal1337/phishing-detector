"""After the graceful-stop phase: no request the API had taken was lost ("0 failed in-flight requests").

Reads the API's and the detector's log lines from stdin (both, one after the other) and the client's record from
RESULTS_DIR/graceful.json (test_faults.py). The API writes a request's line only when it ends, so a request cut off
in flight leaves none there; the detector's line for its analysis (the API forwards X-Request-Id) is the independent
evidence that it had reached the API.

- a request that failed on the client but appears in either log had reached the API: it was lost (the check fails);
- a request that failed on the client and appears in neither log didn't reach the app: counted, not a failure;
- every answer the client got must have been logged by the API, and its analysis by the detector (every 200 scan
  calls the detector's /verdict): without that evidence the check above would prove nothing;
- when the client got no answer at all, the check fails too.

A failure is also printed as an error for GitHub's page of the run, with what the API logged about the requests: the log
itself can't be read there without signing in.

    { docker compose ... logs --no-log-prefix api; docker compose ... logs --no-log-prefix detector; } \
        | docker compose ... run -T runner python contract_tests/check_graceful.py
"""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path


def main() -> int:
    file = Path(os.environ.get("RESULTS_DIR", "/results")) / "graceful.json"
    record = json.loads(file.read_text(encoding="utf-8")) if file.exists() else {"completed": [], "failed": []}
    api, detector, troubles = {}, set(), Counter()
    for line in sys.stdin:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or not str(event.get("request_id", "")).startswith("gs-"):
            continue
        if event.get("event") == "request":
            api[event["request_id"]] = event.get("status")
        elif event.get("event") == "detector_request":
            detector.add(event["request_id"])
        else:  # detector_unavailable and the like: the reason is a word, the error a class name
            troubles[" ".join(str(event[key]) for key in ("event", "reason", "error") if event.get(key))] += 1
    completed = set(record["completed"])
    failed = {request_id: error for request_id, error in record["failed"]}
    reached = set(api) | detector
    lost = sorted(reached.intersection(failed))
    missing = sorted(reached.difference(completed, failed))
    unlogged_answers = sorted(completed - set(api))
    no_detector_line = sorted(completed - detector)
    by_error = dict(sorted(Counter(failed.values()).items()))
    print(f"graceful stop: the API logged {len(api)} of the phase's requests, the detector {len(detector)}; "
          f"{len(completed)} answered, {len(failed)} failed on the client {by_error}, of which {len(lost)} had "
          f"reached the API (lost in flight)")  # fmt: skip
    if lost:
        print(f"  lost in flight: {[(r, failed[r]) for r in lost[:10]]}")
    if missing:
        print(f"  missing client results: {missing[:10]}")
    if unlogged_answers:
        print(f"  answered but not logged: {unlogged_answers[:10]}")
    if no_detector_line:
        print(f"  answered but missing from the detector's log: {no_detector_line[:10]}")
    problem = ("no scan was answered" if not completed else f"{len(lost)} lost in flight" if lost
               else f"{len(missing)} missing client results" if missing
               else "an answer is missing from a log" if unlogged_answers or no_detector_line else None)  # fmt: skip
    if problem:
        print(f"\n::error title=check_graceful.py::{problem}; {len(completed)} answered, {len(failed)} failed {by_error}; "
              f"the API logged {dict(Counter(api.values()))} and {dict(troubles.most_common(5))}")  # fmt: skip
    return 1 if problem else 0


if __name__ == "__main__":
    sys.exit(main())
