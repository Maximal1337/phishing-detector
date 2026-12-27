"""first72.py HOST PATH HELPER [volleys]: two people sign in at HELPER, an instance that runs already and has the same cookie key.
At HOST's first 200 on PATH their 72 requests come at once: 8 pages, and for each person 8 scans, 8 histories, 8 versions, 8
sessions. Then each person's history and scan again, one after the other. With volleys: 30 s later the 202 requests with two
sign-ins, and again 30 s after those. One JSON line each, with the wall clock."""
import os, sys, time, threading, collections, json, http.client
sys.path.insert(0, "contract_tests")
from conftest import OLGA, GUS, password_of
host, path, helper, volleys = sys.argv[1], sys.argv[2], sys.argv[3], len(sys.argv) > 4
T, n = 25, int(os.environ.get('EACH', 8))  # EACH, MANY: a try of the scripts by day, almost without load
pw = {w: password_of(w) for w in (OLGA, GUS)}
def O(h): return {"Origin": f"http://{h}:8000"}
def ask(method, p, body=None, headers={}, timeout=T, h=host):
    c = http.client.HTTPConnection(h, 8000, timeout=timeout)
    try: c.request(method, p, body, headers); r = c.getresponse(); r.read(); return r.status
    except Exception as e: return type(e).__name__
    finally: c.close()
def cookie(w):
    for i in range(5):
        c = http.client.HTTPConnection(helper, 8000, timeout=T)
        c.request("POST", "/api/session", json.dumps({"name": w, "password": pw[w]}).encode(), {"Content-Type": "application/json", **O(helper)})
        r = c.getresponse(); r.read(); got = [v.partition(";")[0] for k, v in r.getheaders() if k.lower() == "set-cookie"]; c.close()
        if r.status == 200: return "; ".join(got)
        time.sleep(3)
    sys.exit("no sign-in at the helper")
cookies = [cookie(w) for w in pw]; signed = time.time()
def form(i): return b'--x\r\nContent-Disposition: form-data; name="email"; filename="a.eml"\r\n\r\nFrom: a@h%d.example\r\n\r\nhello %d %d\r\n--x--\r\n' % (i, i, int(signed))
def burst(jobs):
    rows = []
    def timed(*a):
        t = time.monotonic(); s = ask(*a); rows.append((round(time.monotonic() - t, 2), a[0] + a[1], s))
    begin = time.time(); ts = [threading.Thread(target=timed, args=j) for j in jobs]; [t.start() for t in ts]; [t.join() for t in ts]; end = time.time()
    return dict(begin=round(begin, 3), end=round(end, 3), statuses=dict(collections.Counter(str(x[2]) for x in rows)),
        bad=dict(collections.Counter(f"{x[1]} {x[2]}" for x in rows if x[2] not in (200, 401, 404))), slowest=max(x[0] for x in rows))
def the72(first):  # the mails from number first on: new ones each time, so that the cache knows none
    jobs = [("GET", "/")] * n
    for k in cookies:
        C = {"Cookie": k, **O(host)}
        jobs += [("POST", "/api/scan", form(first + i), {"Content-Type": "multipart/form-data; boundary=x", **C}) for i in range(n)]
        jobs += [("GET", "/api/history", None, C), ("GET", "/api/version", None, C), ("GET", "/api/session", None, C)] * n
    return jobs
jobs = the72(0)
t0 = time.monotonic(); up = {}
while path not in up:
    for p in {"/healthz", path} - set(up):
        if ask("GET", p, timeout=5) == 200: up[p] = time.time()
    if time.monotonic() - t0 > 200: print(json.dumps({"never": "up"})); sys.exit(1)
    if path not in up: time.sleep(0.02)
out = burst(jobs)
h = ask("GET", "/healthz", timeout=15)
again = [ask(m, p, b, {**H, "Cookie": k, **O(host)}) for k in cookies for m, p, b, H in (("GET", "/api/history", None, {}), ("POST", "/api/scan", form(99), {"Content-Type": "multipart/form-data; boundary=x"}))]
print(json.dumps({"volley": "72", "healthz": up.get("/healthz", up[path]), "ready": up[path], "signed": signed, **out, "health": h, "again": again}), flush=True)
if volleys:
    time.sleep(max(0, up[path] + 60 - time.time())); out = burst(the72(200)); h = ask("GET", "/healthz", timeout=15)  # the same people, a warm instance
    print(json.dumps({"volley": "72b", **out, "health": h}), flush=True)
    J = {"Content-Type": "application/json", **O(host)}
    sign_in = lambda w: ("POST", "/api/session", json.dumps({"name": w, "password": pw[w]}).encode(), J)
    many = [("GET", "/"), ("GET", "/api/session"), ("GET", "/api/version"), ("GET", "/favicon.ico"), ("POST", "/api/scan", b"text=hello", {"Content-Type": "application/x-www-form-urlencoded", **O(host)})] * int(os.environ.get('MANY', 40))
    for v in ("202a", "202b"):
        time.sleep(30); out = burst(many + [sign_in(w) for w in pw]); h = ask("GET", "/healthz", timeout=15)
        print(json.dumps({"volley": v, **out, "health": h, "again": [ask(*sign_in(w)) for w in pw]}), flush=True)
