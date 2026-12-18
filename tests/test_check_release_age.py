"""scripts/check_release_age.py: reading the three lock formats (no network), and the detector's lock against main's."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("check_release_age", ROOT / "scripts" / "check_release_age.py")
age = importlib.util.module_from_spec(spec)
spec.loader.exec_module(age)


def test_pip_lock_lines():
    text = "# comment\nflask==3.1.3 \\\n    --hash=sha256:aa\npytest==9.2.0 \\\n    --hash=sha256:bb\n"
    assert age.pip_lock(text) == [("flask", "3.1.3"), ("pytest", "9.2.0")]


def test_npm_lock_releases_and_problems():
    data = {
        "packages": {
            "": {"name": "app"},
            "node_modules/react": {"version": "19.3.1", "resolved": "https://registry.npmjs.org/react/-/react-19.3.1.tgz", "integrity": "sha512-x"},
            "node_modules/@scope/pkg": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz", "integrity": "sha512-y"},
            "node_modules/a/node_modules/b": {"version": "2.0.0", "inBundle": True},  # comes inside a's tarball
            "node_modules/git-dep": {"version": "0.1.0", "resolved": "git+https://example.com/x.git", "integrity": ""},
            "node_modules/linked": {"link": True, "resolved": "../linked"},
        }
    }
    releases, problems = age.npm_lock(data)
    assert releases == [("@scope/pkg", "1.0.0"), ("git-dep", "0.1.0"), ("react", "19.3.1")]
    assert any("git-dep: resolved from git+" in p for p in problems) and any("git-dep: no sha512" in p for p in problems)
    assert any("linked: a link" in p for p in problems)


def test_gradle_lock_lines():
    text = "# Gradle lock\norg.flywaydb:flyway-core:12.11.0=compileClasspath,runtimeClasspath\nredis.clients:jedis:8.0.2=runtimeClasspath\nempty=\n"
    assert age.gradle_lock(text) == [("org.flywaydb", "flyway-core", "12.11.0"), ("redis.clients", "jedis", "8.0.2")]


def _entries(text: str) -> dict[str, str]:
    """Each `name==version` entry of a pip lock with its hash lines, keyed by name."""
    found = {}
    for block in re.split(r"\n(?=[A-Za-z0-9])", text):
        if not block.startswith("#") and "==" in block:
            found[block.split("==")[0]] = block.strip()
    return found


def test_the_detector_lock_copies_mains_entries_verbatim():
    detector = _entries((ROOT / "detector_service" / "requirements.lock").read_text(encoding="utf-8"))
    main = _entries((ROOT / "requirements.lock").read_text(encoding="utf-8"))
    assert set(detector) == {"blinker", "click", "flask", "gunicorn", "itsdangerous", "jinja2", "markupsafe", "werkzeug"}
    for name, entry in detector.items():
        assert entry == main[name], name
