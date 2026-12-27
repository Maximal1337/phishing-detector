"""Temporary. timeline.py NAME (without extension): where each /healthz probe of the attack waited, from the client's times and the JFR."""
import json, re, sys
from collections import Counter, defaultdict
from datetime import datetime
base = sys.argv[1]; rows = [json.loads(l) for l in open(base + ".out") if l.startswith("{")]
every = [r for r in rows if r.get("probe") == 3]; probes = [r for r in every if not r.get("named")]; named = [r for r in every if r.get("named")]; result = rows[-1]
start = min(p["wall"] for p in probes)
q = lambda v, x: sorted(v)[min(len(v) - 1, int(x * len(v)))] if v else 0
for title, some, name in (("connect", probes, "connect"), ("answer", probes, "answer"), ("named: connect", named, "connect"), ("named: answer", named, "answer")):
    v = [p.get(name, p.get("gave_up", 60)) for p in some] or [0]; print(title, len(v), "median %.3f p90 %.3f p95 %.3f max %.3f" % (q(v, .5), q(v, .9), q(v, .95), max(v)), "| over 1 s:", sum(x > 1 for x in v), "over 3 s:", sum(x > 3 for x in v))
for title, some in (("ordinary", probes), ("named", named)):
    late = [p["wall"] - start for p in some if p.get("answer", p.get("gave_up", 60)) > 3]; print(title, "over 3 s: in the first 15 s", sum(x < 15 for x in late), "after", sum(x >= 15 for x in late))
print("failed checks in a row", result["failed_checks_in_a_row"], "held", result["attacker"].get("held"), "during", result["during"]["health"])
print("listen", next(r for r in rows if "listen" in r)["listen"])
queue = [r for r in rows if "queue" in r and start <= r["wall"] <= start + 60]
print("accept queue max", max(r["queue"] for r in queue), "states max", {s: max(r["states"].get(s, 0) for r in queue) for s in ("01", "03", "08")})
print("info", open(base + ".info").read().strip()); print("attacker", {k: v for k, v in result["attacker"].items()}, "first seconds", result["first_seconds"]["health"])
print("sign_in", result["during"]["sign_in"], "scan", result["during"]["scan"])
print("\nprobes, second:connect/answer"); print(" ".join(f"{p['wall'] - start:.0f}:{p.get('connect', -1):.2f}/{p.get('answer', p.get('gave_up', 60)):.1f}" for p in probes))
if named: print("\nnamed probes, second:connect/answer"); print(" ".join(f"{p['wall'] - start:.0f}:{p.get('connect', -1):.2f}/{p.get('answer', p.get('gave_up', 60)):.1f}" for p in named))
print("\nsecond:accept queue/ESTABLISHED/SYN_RECV/CLOSE_WAIT"); print(" ".join(f"{r['wall'] - start:.0f}:{r['queue']}/" + "/".join(str(r["states"].get(s, 0)) for s in ("01", "03", "08")) for r in queue[::3]))
def dump(path):
    """The places where the threads of a dump wait, the most frequent first."""
    skip = ("java.lang.Object.", "java.lang.VirtualThread", "jdk.internal", "java.lang.System", "java.util.concurrent.locks", "java.lang.Thread.")
    places = Counter()
    for block in re.split(r"\n(?=#\d+ )", open(path, errors="replace").read()):
        head, *rest = block.splitlines(); m = re.match(r'#\d+ "(.*?)" (virtual )?(\w+)', head)
        if not m: continue
        lock = next((l.strip()[2:].split("@")[0] for l in rest if "waiting to lock" in l), ""); frames = [l.strip()[3:].split("(")[0].split("/")[-1] for l in rest if l.strip().startswith("at ")]
        places[f"{m[3]} {'virtual' if m[2] else m[1]} {lock} {' < '.join('.'.join(f.split('.')[-2:]) for f in [f for f in frames if not f.startswith(skip)][:5])}"] += 1
    return places
blocks = []  # for each dump: when it began, and what each thread did
for i in (1, 2, 3, 4):
    try:
        text = open(f"{base}.td{i}.txt", errors="replace").read(); blocks.append({int(m[1]): m[0] for m in re.finditer(r"^#(\d+) .*?(?=^#\d+ |\Z)", text, re.M | re.S)})
    except OSError: continue
    try: print(f"\ndump {i}, begun at {datetime.fromisoformat(text.splitlines()[1][:26] + '+00:00').timestamp() - start:.1f} s"); [print(f"{n:4} {p}") for p, n in dump(f"{base}.td{i}.txt").most_common(9)]
    except (OSError, IndexError): pass
try: events = json.load(open(base + ".events.json"))["recording"]["events"]
except OSError: sys.exit()
def when(s):
    m = re.match(r"(.*?)(\.\d+)?([+-]\d\d:\d\d|Z)$", s); return datetime.fromisoformat(m[1] + m[3].replace("Z", "+00:00")).timestamp() + float(m[2] or 0)
def secs(d): m = re.match(r"PT(?:(\d+)H)?(?:(\d+)M)?(?:([\d.]+)S)?", d); return int(m[1] or 0) * 3600 + int(m[2] or 0) * 60 + float(m[3] or 0)
by = defaultdict(list)
for e in events:
    v = e["values"]; v["t"] = when(v["startTime"]); v["d"] = secs(v.get("duration", "PT0S")); by[e["type"].removeprefix("jdk.")].append(v)
print({k: len(v) for k, v in by.items()})
thread = lambda v: (v.get("eventThread") or {}).get("javaThreadId")
name = lambda c: (c or {}).get("name", "?").replace("/", ".")
def top(v):
    f = ((v.get("stackTrace") or {}).get("frames") or [])
    return " < ".join(f"{name(x['method']['type']).split('.')[-1]}.{x['method']['name']}" for x in f[:7])
locks = defaultdict(list)
for v in by["JavaMonitorEnter"]:
    if v["t"] + v["d"] >= start and v["t"] <= start + 65: locks[name(v["monitorClass"]), str(v.get("address", ""))].append(v)
print("\nlocks during the attack: count, total s, longest s, class")
for k, v in sorted(locks.items(), key=lambda x: -sum(e["d"] for e in x[1]))[:12]:
    print(f"{len(v):6} {sum(e['d'] for e in v):9.1f} {max(e['d'] for e in v):7.2f} {k[0]} {k[1]}"); print("        ", Counter(top(e) for e in v).most_common(2), "held by", Counter(((e.get("previousOwner") or {}).get("javaName") or "?").rstrip("0123456789") for e in v).most_common(3))
for who in ("http-nio-8000-Poller", "http-nio-8000-Acceptor"):
    v = [e for k in ("JavaMonitorEnter", "ThreadPark") for e in by[k] if (e.get("eventThread") or {}).get("javaName") == who and start <= e["t"] <= start + 60]
    print(who, "waited", len(v), "times,", round(sum(e["d"] for e in v), 1), "s, longest", round(max([e["d"] for e in v] or [0]), 2), Counter(top(e) for e in v).most_common(2))
samples = [v for v in by["CPUTimeSample"] if start <= v["t"] <= start + 60]
print("\nCPU samples", len(samples), "in virtual threads", sum(bool((v.get("eventThread") or {}).get("virtual")) for v in samples), "| threads", Counter(((v.get("eventThread") or {}).get("javaName") or "?").rstrip("0123456789") for v in samples).most_common(6))
print("top frames", Counter(top(v).split(" < ")[0] for v in samples).most_common(14))
print("collections", len([v for v in by["GarbageCollection"] if start <= v["t"] <= start + 60]), "s", round(sum(v["d"] for v in by["GarbageCollection"] if start <= v["t"] <= start + 60), 1))
began = {thread(v): v["t"] for v in by["VirtualThreadStart"]}
waits = defaultdict(list)
for kind in ("JavaMonitorEnter", "ThreadPark", "VirtualThreadPinned"):
    for v in by[kind]: waits[thread(v)].append((v["t"], v["d"], kind, name(v.get("monitorClass") or v.get("parkedClass")), top(v)))
read, wrote = defaultdict(list), defaultdict(list)
for v in by["SocketRead"]: read[v["port"]].append(v)
for v in by["SocketWrite"]: wrote[v["port"]].append(v)
def in_dumps(t):
    found = []
    for i, block in enumerate(blocks, 1):
        if t in block: found.append(f"dump {i}: {'waits at ' + (re.search(r'waiting to lock <(.*?)@', block[t]) or ['', 'no lock'])[1]}{' in requestId' if 'RequestContextFilter.requestId' in block[t] else ''}")
    return ", ".join(found)
# How long after the request the thread started, and how long the thread itself took from its first read to its first write.
for title, some in (("ordinary", probes), ("named", named)):
    begun, inside = [], []
    for p in some:
        r = [v for v in read[p.get("port")] if v["t"] >= p["wall"] - 0.1]; w = [v for v in wrote[p.get("port")] if v["t"] >= p["wall"] - 0.1]
        if r and w: inside.append(w[0]["t"] - r[0]["t"]); begun.append(r[0]["t"] - p["wall"] - p.get("connect", 0))
    if inside: print(f"{title}: {len(inside)} matched; request to first read p50 {q(begun, .5):.3f} p95 {q(begun, .95):.3f} max {max(begun):.2f}; first read to first write p50 {q(inside, .5):.3f} p95 {q(inside, .95):.3f} max {max(inside):.2f}")
print("\nprobe at, connect, answer | from the request to: the thread's start, the first read, the first write | the thread's waits")
for p in probes + named:
    if p.get("answer", 60) < float(sys.argv[2] if len(sys.argv) > 2 else 1): continue
    sent = p["wall"] + p.get("connect", 0)
    r = [v for v in read[p.get("port")] if v["t"] >= p["wall"] - 0.1]; w = [v for v in wrote[p.get("port")] if v["t"] >= p["wall"] - 0.1]
    t = thread(r[0]) if r else None
    show = lambda x: f"{x - sent:6.2f}" if x else "     -"
    print(f"{'named' if p.get('named') else '     '} {p['wall'] - start:5.1f} {p.get('connect', -1):6.3f} {p.get('answer', p.get('gave_up')):6.2f} | {show(began.get(t))} {show(r[0]['t'] if r else 0)} {show(w[0]['t'] if w else 0)} |",
          "; ".join(f"{k} {c.split('.')[-1]} {d:.2f} s from {a - sent:.2f}" for a, d, k, c, _ in sorted(waits[t]) if d > 0.1 and a >= p["wall"] - 1) if t else "never read", in_dumps(t))
    for i, block in enumerate(blocks, 1):  # what a slow probe's own thread did
        if t in block: print(f"        dump {i}: " + " < ".join([l.strip() for l in block[t].splitlines()[1:]][:14])[:900])
