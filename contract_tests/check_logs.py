"""Check an app's log lines (read from stdin, as `docker compose logs --no-log-prefix <service>` prints them):

- every line is a JSON object with a string "event";
- no line holds the unroutable test DB host or text from the samples (tests/test_webapp.py: 203-204);
- failure events carry only the error class and the request id (plus ts and level in the Java API).

    docker compose ... logs --no-log-prefix legacy | docker compose ... run -T runner python contract_tests/check_logs.py legacy
"""

from __future__ import annotations

import json
import sys
from collections import Counter

FORBIDDEN = ("10.0.0.5", "unusual sign-in", "examp1ebank", "203.0.113", "Subject")
FAILURE_EVENTS = {"history_read_failed", "history_write_failed", "cache_failed", "cache_decode_failed", "detector_unavailable",
                  "analysis_failed", "unhandled_error"}  # fmt: skip
FAILURE_KEYS = {"event", "error", "request_id", "ts", "level", "reason"}


def main(argv: list[str]) -> int:
    name = argv[1] if len(argv) > 1 else "service"
    events, problems = Counter(), []
    for number, line in enumerate(sys.stdin, 1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            problems.append(f"line {number}: not JSON")
            continue
        if not isinstance(record, dict) or not isinstance(record.get("event"), str):
            problems.append(f"line {number}: no string event")
            continue
        events[record["event"]] += 1
        for phrase in FORBIDDEN:
            if phrase in line:
                problems.append(f"line {number}: holds a forbidden string ({record['event']})")
        if record["event"] in FAILURE_EVENTS and not set(record) <= FAILURE_KEYS:
            problems.append(f"line {number}: {record['event']} has extra fields {sorted(set(record) - FAILURE_KEYS)}")
    print(f"{name}: {sum(events.values())} JSON lines, events {dict(sorted(events.items()))}")
    for problem in problems:
        print(f"  {problem}")
    return 1 if problems or not events else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
