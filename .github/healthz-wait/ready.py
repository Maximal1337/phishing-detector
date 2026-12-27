"""ready.py HOST...: waits until each /readyz says 200, two minutes at most"""
import http.client, sys, time
end = time.time() + 120
for host in sys.argv[1:]:
    while True:
        try:
            c = http.client.HTTPConnection(host, 8000, timeout=5); c.request("GET", "/readyz")
            if c.getresponse().status == 200: break
        except OSError: pass
        if time.time() > end: sys.exit(f"{host} is not ready")
        time.sleep(0.5)
