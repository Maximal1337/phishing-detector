"""Check a service's log lines (read from stdin, as `docker compose logs --no-log-prefix <service>` prints them):

- every line is a JSON object with a string "event";
- no line holds the unroutable test DB host, text from the samples (tests/test_webapp.py: 203-204), or a test secret:
  the databases' passwords, the Basic password, or the Authorization value it makes;
- failure events carry only the error class and the request id (plus ts, level and reason in the Java API);
- with --phase, the log holds at least the lines that phase writes, so a log that missed a phase fails instead of
  passing quietly; with --events, it holds every (event, request id) a fault phase recorded; with --absent, it holds
  none of these events.

    docker compose ... logs --no-log-prefix legacy | docker compose ... run -T runner python contract_tests/check_logs.py legacy

--saved DIR checks every log scripts/contract.sh saved there instead, each named <order>.<service>.<phase>.log, with
that phase's minimum.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from collections import Counter
from pathlib import Path

# The unroutable DB host of the DB_HOST=10.0.0.5 runs, and text from the samples.
FORBIDDEN = ("10.0.0.5", "unusual sign-in", "examp1ebank", "203.0.113", "Subject")
FAILURE_EVENTS = {"history_read_failed", "history_write_failed", "cache_failed", "cache_decode_failed", "detector_unavailable",
                  "analysis_failed", "unhandled_error"}  # fmt: skip
FAILURE_KEYS = {"event", "error", "request_id", "ts", "level", "reason"}

# The least each phase's log holds: (event, status or None) -> lines. Counted from what the phase sends.
PHASES = {
    # the contract suite, then the differential runs with a cache, on one app container
    "contract": {("request", 200): 101, ("request", 400): 10, ("request", 401): 40, ("request", 404): 3,
                 ("request", 405): 5, ("request", 413): 6, ("request", 500): 2},
    # one differential run (the sequence has 46 steps, one of them the crashing email)
    "differential": {("request", 200): 36, ("request", 500): 1},
    # the database and cache faults, then the smoke test (which also sends a wrong password)
    "faults": {("history_read_failed", None): 3, ("history_write_failed", None): 3, ("cache_failed", None): 12,
               ("request", 503): 1, ("request", 401): 1, ("request", 200): 10},
    # the same, plus shared state, the detector faults and the graceful stop: the Java API's last container
    "faults-java": {("history_read_failed", None): 6, ("history_write_failed", None): 6, ("cache_failed", None): 12,
                    ("detector_unavailable", None): 2, ("request", 503): 3, ("request", 401): 1, ("request", 200): 50},
    # the detector: every scan through the Java API calls it
    "detector": {("detector_request", None): 100},
    # the migrate job: it ran and finished at least once
    "migrate": {("schema_migrated", None): 1},
}  # fmt: skip


def secrets() -> list[str]:
    """The test placeholders (compose.test.yml) that must never reach a log line."""
    found = ["ci-only"]  # the test databases' passwords all start with it
    user, password = os.environ.get("BASIC_AUTH_USER", ""), os.environ.get("BASIC_AUTH_PASSWORD", "")
    if password:
        found += [password, base64.b64encode(f"{user}:{password}".encode()).decode()]
    return found


def matches(record: dict, wanted: dict) -> bool:
    return (record.get("event") == wanted["event"]
            and ("request_id" not in wanted or record.get("request_id") == wanted["request_id"])
            and ("message" not in wanted or wanted["message"] in str(record.get("message", ""))))  # fmt: skip


def check(lines, name: str, phase: str | None = None, events_file: str | None = None,
          absent: tuple[str, ...] = ()) -> bool:
    """Prints what the log holds and its problems; True if it has none."""
    forbidden = (*FORBIDDEN, *secrets())
    events, statuses, records, problems = Counter(), Counter(), [], []
    for number, line in enumerate(lines, 1):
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
        statuses[(record["event"], record.get("status"))] += 1
        records.append(record)
        decoded = json.dumps(record, ensure_ascii=False)  # a secret written with \u escapes is caught here too
        for phrase in forbidden:
            if phrase in line or phrase in decoded:
                problems.append(f"line {number}: holds a forbidden string ({record['event']})")
        if record["event"] in FAILURE_EVENTS and not set(record) <= FAILURE_KEYS:
            problems.append(f"line {number}: {record['event']} has extra fields {sorted(set(record) - FAILURE_KEYS)}")
    requests = {status: n for (event, status), n in sorted(statuses.items(), key=str) if event == "request"}
    print(f"{name}: {sum(events.values())} JSON lines, events {dict(sorted(events.items()))}; "
          f"request statuses {requests}")
    for (event, status), least in PHASES.get(phase, {}).items():
        found = statuses[(event, status)] if status is not None else events[event]
        if found < least:
            what = f"{event} lines" + (f" with status {status}" if status else "")
            problems.append(f"phase {phase}: {found} {what}, expected at least {least}")
    if events_file:
        wanted = json.loads(Path(events_file).read_text(encoding="utf-8"))
        missing = [w for w in wanted if not any(matches(r, w) for r in records)]
        print(f"  {len(wanted) - len(missing)} of the {len(wanted)} lines {events_file} requires are there")
        problems += [f"missing: {w}" for w in missing]
    for event in absent:
        if events[event]:
            problems.append(f"{events[event]} {event} lines, expected none")
    if not events:
        problems.append("no log lines")
    for problem in problems:
        print(f"  {problem}")
    return not problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("name", nargs="?", default="service", help="the service and phase, for the output")
    parser.add_argument("--phase", choices=sorted(PHASES), help="require at least the lines this phase writes")
    parser.add_argument("--events", help="a JSON file of the lines a fault phase requires (test_faults.py writes it)")
    parser.add_argument("--absent", action="append", default=[], help="an event that must not appear")
    parser.add_argument("--saved", help="check every <order>.<service>.<phase>.log in this directory instead of stdin")
    args = parser.parse_args(argv[1:])
    if not args.saved:
        return 0 if check(sys.stdin, args.name, args.phase, args.events, tuple(args.absent)) else 1
    files = sorted(Path(args.saved).glob("*.log"))
    failed = []
    for file in files:
        _, service, phase, _ = file.name.split(".")
        with file.open(encoding="utf-8", errors="replace") as lines:
            if not check(lines, f"{service} ({phase})", phase):
                failed.append(file.name)
    print(f"{len(files)} saved logs checked, {len(failed)} failed {failed if failed else ''}".rstrip())
    return 1 if failed or not files else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
