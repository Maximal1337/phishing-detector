"""The fault runner must exit even when a simulated request raises."""

import subprocess
import sys
from pathlib import Path


def test_slow_request_exception_stops_parallel_scans():
    # Isolate non-daemon threads so a regression can't hang the test suite.
    subprocess.run(
        [sys.executable, "-c", """
import sys
import threading
import time
from types import SimpleNamespace
sys.path.insert(0, "..")
import test_faults as faults

started = threading.Event()
def scan(raw, **kwargs):
    if kwargs:
        assert started.wait(2)
        raise TimeoutError("simulated timeout")
    started.set()
    time.sleep(0.01)
    return SimpleNamespace(status=200)

faults.scan_file = scan
faults._slow_input = lambda: b"slow"
try:
    faults.test_a_slow_input_is_cut_off_while_other_scans_keep_answering()
except TimeoutError as exc:
    assert str(exc) == "simulated timeout"
else:
    raise AssertionError("missing scan error")
"""],
        cwd=Path(__file__).resolve().parents[1] / "contract_tests",
        timeout=6,
        check=True,
    )
