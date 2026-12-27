"""slow_clients.py with a closer look at /healthz: for each probe the time to connect and the time to the answer, and twice a
second the API's accept queue and connections by state. Same arguments; JSON lines, the last one is slow_clients.py's own."""
import json, os, socket, sys, threading, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
sys.path.insert(0, "/app/contract_tests")
import slow_clients as sc

HOST, PORT = sc.TARGET.hostname, sc.TARGET.port or 80
probes, queue, phase, ask = [], [], [0], sc.request


def request(method, path, **more):
    if path != "/healthz":
        return ask(method, path, **more)
    return probe()


def probe(name=""):
    """With a name of its own (X-Request-Id) the API doesn't make one up for the request."""
    r = {"probe": phase[0], "named": bool(name), "wall": round(time.time(), 4)}; probes.append(r); t = time.monotonic()
    try:
        with socket.create_connection((HOST, PORT), 60) as s:
            r["connect"], r["port"] = round(time.monotonic() - t, 4), s.getsockname()[1]
            s.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" + name.encode() + b"\r\n")
            data = s.recv(65536); r["answer"] = round(time.monotonic() - t, 4)
            if not data: raise EOFError
            r["status"] = int(data.split()[1])
    except Exception as e:
        r["status"], r["gave_up"] = type(e).__name__, round(time.monotonic() - t, 4); raise
    return SimpleNamespace(status=r["status"])


class Watch(sc.Watch):
    def run(self, seconds):
        phase[0] += 1; print(f"PHASE {phase[0]} {time.time():.3f}", flush=True)  # 1 warm-up, 2 alone, 3 the attack
        if phase[0] == 3 and os.environ.get("NAMED"): threading.Thread(target=named, args=(seconds,), daemon=True).start()
        return super().run(seconds)


def named(seconds):
    """As many probes again, each a quarter of a second after an ordinary one, with a name of its own."""
    def quiet(i):
        try: probe(f"X-Request-Id: probe-{i}\r\n")
        except Exception: pass
    began = time.monotonic()
    with ThreadPoolExecutor(128) as pool:
        for i in range(int(seconds / sc.PROBE_EVERY)):
            time.sleep(max(0.0, began + (i + 0.5) * sc.PROBE_EVERY - time.monotonic())); pool.submit(quiet, i)


def sample():
    while True:
        states, waiting = Counter(), 0
        for table in ("/proc/net/tcp", "/proc/net/tcp6"):
            for line in open(table).read().splitlines()[1:]:
                a = line.split()
                if int(a[1].rsplit(":", 1)[1], 16) == PORT:
                    if a[3] == "0A": waiting += int(a[4].split(":")[1], 16)  # of a listening socket: the accept queue
                    else: states[a[3]] += 1
        queue.append({"queue": waiting, "wall": round(time.time(), 2), "states": states}); time.sleep(0.5)


def listen():
    names, values = [l.split() for l in open("/proc/net/netstat") if l.startswith("TcpExt")]
    return {k: int(v) for k, v in zip(names[1:], values[1:]) if k in ("ListenOverflows", "ListenDrops", "TCPTimeouts", "TCPSynRetrans")}


if __name__ == "__main__":
    sc.request, sc.Watch = request, Watch
    before = listen(); threading.Thread(target=sample, daemon=True).start()
    a = sys.argv[1:]; o = dict(zip(a[1::2], a[2::2]))
    result = sc.run(a[0], int(o["--connections"]), float(o["--seconds"]), float(o["--warm-up"]), float(o["--alone"]), 0, int(o.get("--accounts", 1)))
    for r in [*probes, *queue, {"listen": [before, listen()]}, result]: print(json.dumps(r), flush=True)
