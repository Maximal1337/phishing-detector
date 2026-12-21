"""The hash-locked install on Windows: every package that a locked package needs on Windows is in the locks too.

pip evaluates environment markers against the interpreter that runs it, so a resolve on Linux never lists what only
Windows needs (colorama for pytest and click), and `pip install --require-hashes` then stops on Windows.
requirements-dev.lock carries those packages on lines marked `sys_platform == "win32"`. The tests below check those
lines offline. With the report of a win_amd64 dry-run, the same file checks every locked package's
Windows requirements (network; run it in a container):

    pip install --dry-run --ignore-installed --platform win_amd64 --python-version 3.13 --implementation cp \\
        --only-binary :all: --require-hashes --report win.json -r detector_service/requirements.lock \\
        -r requirements-dev.lock
    python tests/test_windows_lock.py win.json detector_service/requirements.lock requirements-dev.lock

Standard library and `packaging` (pip's own copy when it isn't installed), so it also runs on a bare Python image.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

try:
    from packaging.markers import Marker
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name
except ImportError:  # a bare Python image: pip vendors packaging
    from pip._vendor.packaging.markers import Marker
    from pip._vendor.packaging.requirements import Requirement
    from pip._vendor.packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parent.parent
# Marker variables as on 64-bit Windows; the rest (python_version, ...) come from the running interpreter.
WINDOWS = {"sys_platform": "win32", "platform_system": "Windows", "os_name": "nt", "platform_machine": "AMD64"}
LINUX = {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix", "platform_machine": "x86_64"}
LOCK_LINE = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)\s*(?:;\s*([^\\]*?))?\s*\\?$", re.M)


def lock_entries(*texts: str) -> dict[str, tuple[str, str | None]]:
    """{canonical name: (version, marker or None)} of every `name==version [; marker]` line."""
    return {canonicalize_name(m.group(1)): (m.group(2), m.group(3) or None) for text in texts for m in LOCK_LINE.finditer(text)}


def windows_gaps(report: dict, locked: dict[str, tuple[str, str | None]]) -> list[str]:
    """What a Windows install of the report's packages needs that the locks don't give: a missing package, or a
    locked version outside the required range. Optional extras count only when the report asked for them."""
    gaps = []
    for item in report["install"]:
        metadata = item["metadata"]
        extras = [""] + list(item.get("requested_extras") or [])
        for line in metadata.get("requires_dist") or []:
            requirement = Requirement(line)
            if requirement.marker and not any(requirement.marker.evaluate({**WINDOWS, "extra": e}) for e in extras):
                continue
            name = canonicalize_name(requirement.name)
            if name not in locked:
                gaps.append(f"{metadata['name']} needs {line!r}: {name} is not in the locks")
            elif not requirement.specifier.contains(locked[name][0], prereleases=True):
                gaps.append(f"{metadata['name']} needs {line!r}: the locks pin {name}=={locked[name][0]}")
    return gaps


def main(argv: list[str]) -> int:
    report = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    locked = lock_entries(*(Path(p).read_text(encoding="utf-8") for p in argv[2:]))
    gaps = windows_gaps(report, locked)
    names = sorted(canonicalize_name(i["metadata"]["name"]) for i in report["install"])
    print(f"{len(names)} packages in the report, {len(locked)} in the locks; Windows-only lines in the locks: "
          + ", ".join(f"{n} ({m})" for n, (_, m) in sorted(locked.items()) if m))  # fmt: skip
    for gap in gaps:
        print(f"  {gap}")
    print(f"{len(gaps)} Windows requirements missing from the locks")
    return 1 if gaps else 0


# --- unit tests (offline) ------------------------------------------------------------------------------------------


def test_the_windows_lines_install_on_windows_only():
    locked = lock_entries((ROOT / "requirements-dev.lock").read_text(encoding="utf-8"))
    assert locked["colorama"][1] == 'sys_platform == "win32"'
    assert Marker(locked["colorama"][1]).evaluate(WINDOWS) is True
    assert Marker(locked["colorama"][1]).evaluate(LINUX) is False  # the runner image and CI skip it
    detector = lock_entries((ROOT / "detector_service" / "requirements.lock").read_text(encoding="utf-8"))
    assert all(marker is None for _, marker in detector.values())  # the detector's lock has no Windows-only lines


def test_a_windows_only_requirement_must_be_locked():
    report = {"install": [{"metadata": {"name": "pytest", "version": "9.2.0", "requires_dist": [
        'colorama>=0.4; sys_platform == "win32"', 'exceptiongroup>=1; python_version < "3.11"',
        "pluggy<2,>=1.5", 'hypothesis>=3.56; extra == "dev"']}}]}  # fmt: skip
    without = lock_entries("pytest==9.2.0 \\\npluggy==1.7.0 \\\n")
    assert windows_gaps(report, without) == ["pytest needs 'colorama>=0.4; sys_platform == \"win32\"': colorama is not in the locks"]
    old = lock_entries('pytest==9.2.0\npluggy==1.7.0\ncolorama==0.3.9 ; sys_platform == "win32" \\\n')
    assert windows_gaps(report, old) == ["pytest needs 'colorama>=0.4; sys_platform == \"win32\"': the locks pin colorama==0.3.9"]
    full = lock_entries('pytest==9.2.0\npluggy==1.7.0\ncolorama==0.4.6 ; sys_platform == "win32" \\\n')
    assert windows_gaps(report, full) == []


if __name__ == "__main__":
    sys.exit(main(sys.argv))
