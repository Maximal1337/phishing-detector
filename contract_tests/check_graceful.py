"""After the graceful-stop phase: no request the API had taken was lost ("0 failed in-flight requests").

Reads the API's log lines from stdin and the client's record from RESULTS_DIR/graceful.json (test_faults.py):

- a request the API logged was in flight; if its client got no answer, it was lost (the check fails);
- a request that failed on the client and that the API never logged didn't reach the app: counted, not a failure;
- every answer the client got must have been logged by the API.

    docker compose ... logs --no-log-prefix api | docker compose ... run -T runner python contract_tests/check_graceful.py
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def main() -> int:
    record = json.loads((Path(os.environ.get("RESULTS_DIR", "/results")) / "graceful.json").read_text(encoding="utf-8"))
    logged = {}
    for line in sys.stdin:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("event") == "request" and str(event.get("request_id", "")).startswith("gs-"):
            logged[event["request_id"]] = event.get("status")
    completed = set(record["completed"])
    failed = {request_id: error for request_id, error in record["failed"]}
    lost = sorted(r for r in failed if r in logged)
    unlogged_answers = sorted(completed - set(logged))
    print(f"graceful stop: the API logged {len(logged)} of the phase's requests; {len(completed)} answered, "
          f"{len(failed)} failed on the client, of which {len(lost)} had reached the API (lost in flight)")  # fmt: skip
    if lost:
        print(f"  lost in flight: {lost[:10]}")
    if unlogged_answers:
        print(f"  answered but not logged: {unlogged_answers[:10]}")
    return 1 if lost or unlogged_answers else 0


if __name__ == "__main__":
    sys.exit(main())
