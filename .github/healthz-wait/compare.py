"""Temporary. compare.py NAME...: a line for each run in out/, printed at once and also when it is not whole; then the pairs."""
import json, os, re, sys
q = lambda v, x: sorted(v)[min(len(v) - 1, int(x * len(v)))] if v else -1
text = lambda f: open(f, errors="replace").read() if os.path.exists(f) else ""
p95 = {}
for name in sys.argv[1:]:
    rows = []
    for l in text(f"out/{name}.out").splitlines():
        try: rows += [json.loads(l)] if l.startswith("{") else []
        except ValueError: print(f"{name}: a cut line: {l[:200]}")
    r = rows[-1] if rows else {}
    probes = [x for x in rows if x.get("probe") == 3]; v = [x.get("answer", x.get("gave_up", 60)) for x in probes]; p95[name] = q(v, .95)
    first = min([x["wall"] for x in probes] or [0]); early = [y for x, y in zip(probes, v) if x["wall"] - first < 15]; late = [y for x, y in zip(probes, v) if x["wall"] - first >= 15]
    waits = [sum("BLOCKED" in b.splitlines()[0] and "RequestContextFilter.requestId" in b for b in re.split(r"\n(?=#\d+ )", text(f"out/{name}.td{i}.txt")) if b.strip()) for i in (1, 2, 3)]
    d = r.get("during", {})
    print(f"{name}: /healthz n {len(v)} p50 {q(v, .5):.2f} p95 {p95[name]:.2f} max {max(v or [-1]):.2f}; from 15 s p95 {q(late, .95):.2f}; over 3 s: first 15 s {sum(x > 3 for x in early)}, after {sum(x > 3 for x in late)}; failed in a row {r.get('failed_checks_in_a_row')};"
          f" not 200: {[(round(x['wall'] - first), x.get('status')) for x in probes if x.get('status') != 200][:12]}; attacker {({k: r['attacker'].get(k) for k in ('opened', 'held')} if 'attacker' in r else 'NO RESULT')}; {f'threads waiting in requestId {waits}' if os.path.exists(f'out/{name}.td1.txt') else 'no dumps'};"
          f" sign-in {d.get('sign_in')}; scan {d.get('scan')}; {text(f'out/{name}.info').strip()}", flush=True)
    for l in [l for l in text(f"out/{name}.log").splitlines() if l.strip() and not l.startswith("{")][-5:]: print(f"{name}: the API's log, not JSON: {l[:300]}")
for i in (1, 2, 3):
    if f"old{i}" in p95 and f"new{i}" in p95: print(f"pair {i}: old {p95[f'old{i}']:.2f} s, new {p95[f'new{i}']:.2f} s, {p95[f'old{i}'] / max(p95[f'new{i}'], .001):.1f} times")
