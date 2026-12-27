"""Temporary. The API's processors in each 30 s; a new container begins a new line."""
import sys
last, line = None, []
for row in open(sys.argv[1]):
    now, *use = map(float, row.split())
    if not use: continue
    if last and use[0] >= last[1]: line.append(f"{(use[0] - last[1]) / 1e6 / (now - last[0]):.2f}")
    elif line: print(" ".join(line)); line = []
    last = now, use[0]
print(" ".join(line))
