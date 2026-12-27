"""Temporary. stopped.py NAME: when the API of a run stopped, next to the attack and the dumps. Times in seconds from the attack's start."""
import json, os, re, sys
from datetime import datetime
base = f"out/{sys.argv[1]}"; text = lambda x: open(base + x, errors="replace").read() if os.path.exists(base + x) else ""
def when(s): m = re.match(r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(\.\d+)?", s); return datetime.fromisoformat(m[1] + "+00:00").timestamp() + float(m[2] or 0)
rows = []
for l in text(".out").splitlines():
    try: rows += [json.loads(l)] if l.startswith("{") else []
    except ValueError: pass
phase = {m[1]: float(m[2]) for m in re.finditer(r"^PHASE (\d) ([\d.]+)", text(".out"), re.M)}; start = phase.get("3", 0)
print("info:", text(".info").strip()); print("phases:", {k: round(v - start, 1) for k, v in phase.items()}, "attack's start:", datetime.fromtimestamp(start).isoformat())
for i in (1, 2, 3):
    t = text(f".td{i}.txt").splitlines(); print(f"dump {i}: begun at", round(when(t[1]) - start, 1) if len(t) > 1 else "no dump", "lines", len(t), "last:", t[-1][:120] if t else "")
probes = [r for r in rows if r.get("probe") == 3]
print("last probes: second, status, seconds", [(round(p["wall"] - start, 1), p.get("status"), p.get("answer", p.get("gave_up"))) for p in probes[-14:]])
queue = [r for r in rows if "queue" in r]; print("last samples of the connections:", [(round(r["wall"] - start, 1), r["queue"], r["states"]) for r in queue[-3:]])
log = text(".log").splitlines(); print("log:", len(log), "lines, not JSON:"); [print("   ", l[:400]) for l in log if l.strip() and not l.startswith("{")][-20:]
events = []
for l in log:
    try: e = json.loads(l) if l.startswith("{") else {}
    except ValueError: print("    cut:", l[:300]); continue
    if e and e.get("event") != "request": events.append(l)
print("last lines of the log:"); [print("   ", l[:300]) for l in log[-4:]]; print("last events but requests:"); [print("   ", l[:300]) for l in events[-6:]]
print("jcmd:", text(".jcmd")[-1500:]); print("err:", text(".err")[-900:]); print(".out, not JSON:", [l[:300] for l in text(".out").splitlines() if not l.startswith(("{", "PHASE"))][-8:])
