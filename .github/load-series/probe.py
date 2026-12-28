"""How a machine treats a process that is alone on it: one line of JSON for each part. Standard library, no network, no files.

pauses    one thread reads the clock without a rest. A gap of more than 1 ms in which the thread's own processor time grew too:
          the thread was "running", but the machine under it stood still. A gap without that time: the kernel ran something else.
wakes     100 times a second: sleep until the planned moment, then the same piece of work. How late, and what the piece took by
          the clock and in processor time; then 1,000 such pieces in a row without sleep.
exchange  two processes, 200 times a second a byte there and back: the time of the way, and the processor time of both for it.

    python -I - [SECONDS] < probe.py      SECONDS for each part, 60 when nothing is given
"""
import json
import os
import resource
import socket
import sys
import time

SECONDS = float(sys.argv[1]) if len(sys.argv) > 1 else 60
clock, own = time.perf_counter_ns, time.thread_time_ns


def spread(times: list[int]) -> dict:  # of nanoseconds, in milliseconds
    times = sorted(times)
    at = {f"p{p}": times[min(len(times) - 1, len(times) * p // 100)] for p in (50, 95, 99)}
    return {name: round(t / 1e6, 4) for name, t in {**at, "max": times[-1], "mean": sum(times) / len(times)}.items()}


def over(times: list[int]) -> dict:
    return {f"over {limit} ms": sum(t > limit * 1e6 for t in times) for limit in (1, 5, 20, 50, 100)}


def machine() -> dict:  # hundredths of a second since the start, of all processors: what the host took, as far as it says so
    with open("/proc/stat") as lines:
        numbers = [int(n) for n in lines.readline().split()[1:]]
    return {"all": sum(numbers[:8]), "idle": numbers[3] + numbers[4], "steal": numbers[7]}


def pauses() -> dict:
    gaps, reads, forced = [], 0, resource.getrusage(resource.RUSAGE_THREAD).ru_nivcsw
    first = older = used = own()
    begin = last = clock()
    while last < begin + SECONDS * 1e9:
        t, u = clock(), own()
        if t - last > 1_000_000:
            gaps.append((t - last, u - older))  # from before the gap until after it, wherever in the loop it was
        older, used, last, reads = used, u, t, reads + 1
    held = [gap for gap, ran in gaps if ran >= gap / 2]
    other = [gap for gap, ran in gaps if ran < gap / 2]
    return {"reads": reads, "thread's share of the time": round((own() - first) / (clock() - begin), 4),
            "machine stood still": {**over(held), "ms": round(sum(held) / 1e6, 1)},
            "kernel ran something else": {**over(other), "ms": round(sum(other) / 1e6, 1)},
            "switches forced": resource.getrusage(resource.RUSAGE_THREAD).ru_nivcsw - forced,
            "longest, ms by the clock and of the thread": [[round(n / 1e6, 2) for n in gap] for gap in sorted(gaps)[:-6:-1]]}


def piece() -> int:
    x = 0
    for i in range(12_000):
        x = (x * 31 + i) & 0xFFFF
    return x


def timed() -> tuple[int, int]:
    t, u = clock(), own()
    piece()
    u = own() - u
    return clock() - t, u


def wakes() -> dict:
    late, work, count = [], [], int(SECONDS * 100)
    used, begin = own(), clock() + 10_000_000
    for i in range(count):
        at = begin + i * 10_000_000
        time.sleep(max(0, at - clock()) / 1e9)
        late.append(clock() - at)
        work.append(timed())
    used = own() - used
    row = [timed() for _ in range(1000)]
    return {"late": {**spread(late), **over(late)}, "piece by the clock": spread([w for w, _ in work]),
            "piece in processor time": spread([c for _, c in work]), "processor ms for a wake, all in": round(used / count / 1e6, 4),
            "in a row: piece by the clock": spread([w for w, _ in row]), "in a row: piece in processor time": spread([c for _, c in row])}


def exchange() -> dict:
    here, there = socket.socketpair()
    child = os.fork()
    if not child:
        here.close()
        while there.recv(1):
            there.send(b"x")
        os._exit(0)
    there.close()
    way, count = [], int(SECONDS * 200)
    used, begin = own(), clock() + 10_000_000
    for i in range(count):
        time.sleep(max(0, begin + i * 5_000_000 - clock()) / 1e9)
        t = clock()
        here.send(b"x")
        here.recv(1)
        way.append(clock() - t)
    used = own() - used
    here.close()
    other = os.wait4(child, 0)[2]
    return {"there and back": {**spread(way), **over(way)}, "processor ms for one, this side": round(used / count / 1e6, 4),
            "processor ms for one, other side": round((other.ru_utime + other.ru_stime) * 1e3 / count, 4)}


with open("/proc/cpuinfo") as lines:
    model = next((line.split(":")[1].strip() for line in lines if line.startswith("model name")), "?")
print(json.dumps({"machine": model, "processors": os.cpu_count(), "kernel": os.uname().release, "seconds": SECONDS}), flush=True)
for part in (pauses, wakes, exchange):
    before = machine()
    result = part()
    after = {name: number - before[name] for name, number in machine().items()}
    print(json.dumps({"part": part.__name__, **result, "machine idle": round(after["idle"] / max(1, after["all"]), 3),
                      "steal, ms": after["steal"] * 10}), flush=True)
