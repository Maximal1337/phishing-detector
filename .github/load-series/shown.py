"""Temporary. shown.py DIR CODE WHAT: the results so far and the steps since the last call as notices on the run's page, which
can be read without signing in. The runner keeps ten for each step of the job and cuts each at 4 KB."""
import json
import sys
from pathlib import Path

folder, code, what = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
CPU = ("api", "detector", "cognito", "db-java", "cache-java", "runner")
SCANS = ("scan", "scan of 15000", "scan of 100000", "scan of 800000", "history", "page")


def text(name: str) -> str:
    return (folder / name).read_text(errors="replace") if (folder / name).exists() else ""


def row(line: str) -> str:
    step = json.loads(line)
    load = step["step"]
    return " ".join(str(value) for value in (
        step["for"], step["size"], load["rate"], step["verdict"], f"({step['not_valid']})" if step["not_valid"] else "", "|",
        load["actions"], load["scans_in_1s"], load["failed"], load["sent_in_50ms"], "|",
        *(f"{load[kind]['p50']}/{load[kind]['p95']}" for kind in SCANS), "|", *(step["cpu"].get(name) for name in CPU), "|",
        *(step["at_limit"].get(name) for name in CPU), "|",
        *(step[name] for name in ("machine_idle", "others", "api_peak_mb", "unhealthy")),
        json.dumps(load["failures"]) if load["failures"] else ""))


lines, seen = text("steps.jsonl").splitlines(), int(text("shown") or 0)
page = [f"exit {code}", "RESULTS", *text("results").splitlines()]
if what.startswith("probe"):
    page += text(f"probe-{what.split()[-1]}.jsonl").splitlines()
if new := lines[seen:]:
    page += ["STEPS for size rate verdict | actions scans_in_1s failed sent_in_50ms | p50/p95 of scan 15K 100K 800K history page"
             " | processors: api detector cognito db cache generator | share of periods at the limit, same order | idle others"
             " api_peak_mb unhealthy", *map(row, new)]
page += ["LOG", *[line for line in text("load.log").splitlines() if line.startswith("20")][-3:]]
(folder / "shown").write_text(str(len(lines)))
chunks = [""]
for line in page:
    line = line[:3000].replace("%", "%25").replace("\r", "") + "%0A"
    if len((chunks[-1] + line).encode()) > 3800:
        chunks.append("")
    chunks[-1] += line
for i, chunk in enumerate(chunks[:10], 1):
    print(f"::notice title={what}, {i} of {len(chunks)}::{chunk}")
