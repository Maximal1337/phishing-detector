"""After the graceful-stop phase: no request the API had taken was lost ("0 failed in-flight requests").

Reads the API's and the detector's log lines from stdin (both, one after the other) and the client's record from
RESULTS_DIR/graceful.json (test_faults.py). The API writes a request's line only when it ends, so a request cut off
in flight leaves none there; the detector's line for its analysis (the API forwards X-Request-Id) is the independent
evidence that it had reached the API.

- a request that failed on the client but appears in either log had reached the API: it was lost (the check fails);
- a request that failed on the client and appears in neither log didn't reach the app: counted, not a failure;
- every answer the client got must have been logged by the API, and its analysis by the detector (every 200 scan
  calls the detector's /verdict): without that evidence the check above would prove nothing.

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
    record = json.loads((Path(os.environ.get("RESULTS_DIR", "/results")) / "graceful.json").read_text(encoding="utf-8"))
    api, detector = {}, set()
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
    completed = set(record["completed"])
    failed = {request_id: error for request_id, error in record["failed"]}
    lost = sorted(r for r in failed if r in api or r in detector)
    unlogged_answers = sorted(completed - set(api))
    no_detector_line = sorted(completed - detector)
    by_error = dict(sorted(Counter(failed.values()).items()))
    print(f"graceful stop: the API logged {len(api)} of the phase's requests, the detector {len(detector)}; "
          f"{len(completed)} answered, {len(failed)} failed on the client {by_error}, of which {len(lost)} had "
          f"reached the API (lost in flight)")  # fmt: skip
    if lost:
        print(f"  lost in flight: {[(r, failed[r]) for r in lost[:10]]}")
    if unlogged_answers:
        print(f"  answered but not logged: {unlogged_answers[:10]}")
    if no_detector_line:
        print(f"  answered but missing from the detector's log: {no_detector_line[:10]}")
    return 1 if lost or unlogged_answers or no_detector_line or not api else 0


if __name__ == "__main__":
    sys.exit(main())
