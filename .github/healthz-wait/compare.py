"""Temporary. compare.py NAME...: a line for each run in out/, then the pairs."""
import json, re, sys
q = lambda v, x: sorted(v)[min(len(v) - 1, int(x * len(v)))]
p95 = {}
for name in sys.argv[1:]:
    rows = [json.loads(l) for l in open(f"out/{name}.out") if l.startswith("{")]; r = rows[-1]
    probes = [x for x in rows if x.get("probe") == 3]; v = [x.get("answer", x.get("gave_up", 60)) for x in probes]; p95[name] = q(v, .95)
    first = min(x["wall"] for x in probes); late = [y for x, y in zip(probes, v) if x["wall"] - first >= 15]
    waits = []
    for i in (1, 2, 3):
        t = open(f"out/{name}.td{i}.txt", errors="replace").read(); b = re.split(r"\n(?=#\d+ )", t)
        waits.append(sum("BLOCKED" in x.splitlines()[0] and "RequestContextFilter.requestId" in x for x in b))
    print(f"{name}: /healthz n {len(v)} p50 {q(v, .5):.2f} p95 {p95[name]:.2f} max {max(v):.2f}; from 15 s p95 {q(late, .95):.2f}; failed in a row {r['failed_checks_in_a_row']}; not 200 {sum(x['status'] != 200 for x in probes)};"
          f" held {r['attacker'].get('held')}; opened {r['attacker'].get('opened')}; threads waiting in requestId {waits}; sign-in {r['during']['sign_in']['n']} median {r['during']['sign_in']['median']} bad {r['during']['sign_in']['bad']};"
          f" scan {r['during']['scan']['n']} median {r['during']['scan']['median']} bad {r['during']['scan']['bad']}; {open(f'out/{name}.info').read().strip()}")
for i in (1, 2, 3):
    if f"old{i}" in p95 and f"new{i}" in p95: print(f"pair {i}: old {p95[f'old{i}']:.2f} s, new {p95[f'new{i}']:.2f} s, {p95[f'old{i}'] / max(p95[f'new{i}'], .001):.1f} times")
