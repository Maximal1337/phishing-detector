"""Check a service's log lines (read from stdin, as `docker compose logs --no-log-prefix <service>` prints them):

- every line is a JSON object with a string "event";
- no line holds the unroutable test host, text from the samples, a token, or a secret of the run: the databases'
  passwords, and every person's login, password and cookie (accounts.json and secrets.txt, see conftest.py);
- failure events carry only the classes of the error and its cause and the request id (plus ts, level, operation and reason);
- with --phase, the log holds at least the lines that phase writes, so a log that missed a phase fails instead of
  passing quietly; with --events, it holds every (event, request id) a fault phase recorded.

    docker compose ... logs --no-log-prefix api \
        | docker compose ... run -T runner python contract_tests/check_logs.py api

--saved DIR checks every log scripts/contract.sh saved there instead, each named <order>.<service>.<phase>.log, with
that phase's minimum.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

RESULTS = Path(os.environ.get("RESULTS_DIR", "/results"))
# The unroutable host of the 10.0.0.5 runs, how every token begins, and text from the samples.
FORBIDDEN = ("10.0.0.5", "eyJ", "unusual sign-in", "examp1ebank", "203.0.113", "Subject")
FAILURE_EVENTS = {"history_read_failed", "history_write_failed", "cache_failed", "cache_decode_failed", "detector_unavailable",
                  "analysis_failed", "unhandled_error", "idp_unavailable", "idp_busy", "jwks_unavailable",
                  "session_tracking_off"}  # fmt: skip
# The API's first calls. None of them may fail while everything they call is there: a start doesn't show it.
WARM_UP_EVENTS = {"sign_in_warmed_up", "history_warmed_up", "connections_opened", "detector_warmed_up", "scan_warmed_up",
                  "keys_fetched"}  # fmt: skip
FAILURE_KEYS = {"event", "error", "cause", "request_id", "ts", "level", "operation", "reason"}

# The least each phase's log holds: (event, status or None) -> lines. Counted from what the phase sends.
PHASES = {
    # the contract suite with the accounts, then the sign-in suite, on one app container
    "contract": {("api_started", None): 1, ("sign_in_stand_in", None): 1, ("sign_in_warmed_up", None): 1, ("history_warmed_up", None): 1,
                 ("detector_warmed_up", None): 1, ("connections_opened", None): 1, ("scan_warmed_up", None): 1, ("keys_fetched", None): 1,
                 ("request", 200): 230, ("request", 201): 10, ("request", 400): 37, ("request", 401): 32, ("request", 403): 14, ("request", 404): 21, ("request", 405): 7,
                 ("request", 409): 5, ("request", 413): 10, ("request", 415): 1, ("request", 500): 1},
    # the second instance, which only the sign-in suite calls
    "second": {("request", 200): 5, ("request", 401): 11},
    # one differential run (the sequence has 46 steps, one of them the crashing email)
    "differential": {("request", 200): 36, ("request", 500): 1},
    # two of them on one container: alone, and next to an organisation that scans the whole sequence twice
    "neighbour": {("request", 200): 4 * 36, ("request", 500): 4},
    # every fault phase but the unroutable ones, the graceful stop and the smoke test: the API's last container
    "faults": {("history_read_failed", None): 8, ("history_write_failed", None): 7, ("cache_failed", None): 12,
               ("detector_unavailable", None): 2, ("idp_unavailable", None): 12, ("request", 503): 33, ("request", 401): 1,
               ("request", 200): 50, ("request", 429): 100},  # the flood alone brings thousands
    # the detector: every scan through the API calls it
    "detector": {("detector_request", None): 100},
    # the migrate job: it ran and finished at least once
    "migrate": {("schema_migrated", None): 1, ("api_login_set", None): 1},
    # the first-admin job: every start of the stack runs it
    "first-admin": {("session_tracking_on", None): 1, ("organisation_ready", None): 1},
}  # fmt: skip


def secrets() -> list[str]:
    """What must never reach a log line."""
    found = ["ci-only"]  # the test databases' passwords and the first temporary password all start with it
    accounts, seen = RESULTS / "accounts.json", RESULTS / "secrets.txt"
    if accounts.exists():
        for name, password in json.loads(accounts.read_text(encoding="utf-8")).items():
            found += [name.split("@")[0], password]
    if seen.exists():
        found += set(seen.read_text(encoding="utf-8").splitlines())
    return found


def matches(record: dict, wanted: dict) -> bool:
    """Every field as wanted; of a message only a part."""
    return all(value in str(record.get(key, "")) if key == "message" else record.get(key) == value for key, value in wanted.items())


def check(lines, name: str, phase: str | None = None, events_file: str | None = None) -> bool:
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
        if record["event"] in FAILURE_EVENTS and not all(re.fullmatch(r"\w+", str(record.get(key))) for key in ("error", "cause")):
            problems.append(f"line {number}: {record['event']} has more than a class name in its error or cause field")
        if phase == "contract" and record["event"] in WARM_UP_EVENTS and record.get("error") is not None:
            problems.append(f"line {number}: {record['event']} failed: {record['error']}")
        if phase == "contract" and record["event"] == "warm_up_unfinished":
            problems.append(f"line {number}: the first calls took longer than they may")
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
        if missing:  # what gunicorn says of a worker that died in another way
            problems += [f"there is: {r['message']}" for r in records if r["event"] == "gunicorn" and r.get("level") in ("error", "critical")]
    if not events:
        problems.append("no log lines")
    for problem in problems:
        print(f"::error title=check_logs.py on {name}::{problem}")  # GitHub shows such a line on the run's page
    return not problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("name", nargs="?", default="service", help="the service and phase, for the output")
    parser.add_argument("--phase", choices=sorted(PHASES), help="require at least the lines this phase writes")
    parser.add_argument("--events", help="a JSON file of the lines a fault phase requires (test_faults.py writes it)")
    parser.add_argument("--saved", help="check every <order>.<service>.<phase>.log in this directory instead of stdin")
    args = parser.parse_args(argv[1:])
    if not args.saved:
        return 0 if check(sys.stdin, args.name, args.phase, args.events) else 1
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
