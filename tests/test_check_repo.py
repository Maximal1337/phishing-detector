"""scripts/check_repo.py: a clean repository passes, and each rule fails on its own fixture. Every case runs in a new
temporary git repository, isolated from the developer's git settings. They need git, which the test runner image
doesn't have: there they are skipped; CI's tests job and a host checkout run them.

The note-reference fixtures are built from parts, so that this file passes the rule it tests."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("check_repo", ROOT / "scripts" / "check_repo.py")
check_repo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_repo)

if shutil.which("git") is None:
    pytest.skip("git is not installed", allow_module_level=True)

DIGEST = "@sha256:" + "a" * 64
SHA = "b" * 40
CLEAN = {
    "Dockerfile": (
        f"FROM --platform=linux/amd64 python:3.13{DIGEST} AS Base\n"
        "FROM base AS test\n"  # an earlier stage, case-insensitively
        "FROM scratch\n"
        "RUN <<EOF\n"
        "from os import path\n"  # a heredoc body, not an instruction
        "EOF\n"
        "RUN echo one \\\n"
        "    from two\n"  # a continued line, not an instruction
    ),
    "compose.yml": (
        "services:\n"
        "  app:\n"
        "    build: .\n"
        "    image: local-app\n"
        "  job:\n"
        "    image: local-app  # the app's image\n"
        "    pull_policy: never\n"
        "  db:\n"
        f"    image: postgres:18{DIGEST}\n"
    ),
    ".github/workflows/ci.yml": (
        "jobs:\n"
        "  test:\n"
        "    services:\n"
        "      postgres:\n"
        f"        image: postgres:18{DIGEST}\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{SHA} # v7\n"
        "      - run: |\n"
        "          docker run --rm \\\n"
        f"            ghcr.io/example/tool:v1{DIGEST} \\\n"
        "            scan\n"
    ),
    "scripts/run.sh": "#!/usr/bin/env bash\necho ok\n",
    "README.md": "A T-shirt, D-12345, R-2, an E-mail, K-means and Q-1 are not note ids; a decision about notes is no reference.\n",
    "tools/start.bat": "@echo off\r\necho ok\r\n",
    # AWS's example account IDs, 12 digits inside a hash, and runs of 11 and 13 digits
    "docs/ids.md": "111122223333 123456789012 000000000000 a" + "9" * 12 + " " + "9" * 12 + "F " + "9" * 11 + " " + "9" * 13 + "\n",
}


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A new repository on branch main with the clean files committed; git ignores the developer's settings."""
    (tmp_path / "gitconfig").write_text("", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for role in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{role}_NAME", "Test")
        monkeypatch.setenv(f"GIT_{role}_EMAIL", "test@example.com")
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "core.autocrlf", "false")
    for name, text in CLEAN.items():
        _write(root, name, text)
    _commit(root, "Add the project", executable=["scripts/run.sh"])
    return root


def _write(root: Path, name: str, text: str | bytes) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))


def _commit(root: Path, message: str, executable: list[str] = ()) -> None:
    for name in executable:
        os.chmod(root / name, 0o755)  # Linux records the file's mode on the next add; Windows keeps the index's
    _git(root, "add", "-A")
    for name in executable:
        _git(root, "update-index", "--chmod=+x", name)
    _git(root, "commit", "-q", "-m", message)


def _check(root: Path, capsys, **options) -> tuple[int, list[str]]:
    code = check_repo.main(root, **options)
    return code, capsys.readouterr().out.splitlines()


def _fails_with(root: Path, capsys, expected: str) -> None:
    code, lines = _check(root, capsys)
    assert code == 1 and any(expected in line for line in lines), lines
    assert lines[-1].endswith(" 1 problems"), lines  # this fixture's problem only


def test_a_clean_repository_passes(repo, capsys):
    code, lines = _check(repo, capsys)
    assert code == 0, lines
    assert lines == ["check_repo: 7 tracked files, 1 scripts, 0 commits since main (messages and files), 0 problems"]


# --- digests and SHAs ------------------------------------------------------------------------------------------------


def test_a_bare_from_fails(repo, capsys):
    _write(repo, "app/Dockerfile", "FROM python\n")  # an implicit :latest
    _commit(repo, "Add an app image")
    _fails_with(repo, capsys, "app/Dockerfile:1: FROM without @sha256: python")


def test_a_from_with_a_platform_flag_and_a_tag_only_fails(repo, capsys):
    _write(repo, "web.Dockerfile", "FROM --platform=$BUILDPLATFORM node:26 AS web\n")
    _commit(repo, "Add a web image")
    _fails_with(repo, capsys, "web.Dockerfile:1: FROM without @sha256: node:26")


def test_a_from_of_a_later_stage_fails(repo, capsys):
    _write(repo, "two.Dockerfile", f"FROM build\nFROM python:3.13{DIGEST} AS build\n")
    _commit(repo, "Add stages")
    _fails_with(repo, capsys, "two.Dockerfile:1: FROM without @sha256: build")


def test_a_from_after_a_comment_ending_in_a_backslash_fails(repo, capsys):
    _write(repo, "c.Dockerfile", "# see \\\nFROM python:3.13\n")  # a comment never continues an instruction
    _commit(repo, "Add an image")
    _fails_with(repo, capsys, "c.Dockerfile:2: FROM without @sha256: python:3.13")


def test_a_shift_in_a_run_line_is_not_a_heredoc(repo, capsys):
    _write(repo, "s.Dockerfile", f"FROM python:3.13{DIGEST}\nRUN echo $((1<<2))\nFROM node:26\n")
    _commit(repo, "Add an image")
    _fails_with(repo, capsys, "s.Dockerfile:3: FROM without @sha256: node:26")


def test_a_local_phishdet_image_needs_build_or_pull_policy_never(repo, capsys):
    _write(repo, "compose.test.yml", "services:\n  job:\n    image: phishdet-test-legacy\n")  # no name exemption
    _commit(repo, "Add a compose file")
    _fails_with(repo, capsys, "compose.test.yml:3: image without @sha256: phishdet-test-legacy")


def test_a_compose_image_without_build_or_pull_policy_never_fails(repo, capsys):
    _write(repo, "docker-compose.yml", "services:\n  job:\n    image: local-app\n    pull_policy: missing\n")
    _commit(repo, "Add a compose file")
    _fails_with(repo, capsys, "docker-compose.yml:3: image without @sha256: local-app")


def test_an_unpinned_action_fails(repo, capsys):
    _write(repo, ".github/workflows/lint.yml", "jobs:\n  lint:\n    steps:\n      - uses: actions/setup-python@v7\n")
    _commit(repo, "Add a lint workflow")
    _fails_with(repo, capsys, ".github/workflows/lint.yml:4: uses: is not pinned to a 40-hex SHA: actions/setup-python@v7")


def test_a_workflow_image_without_a_digest_fails(repo, capsys):
    _write(repo, ".github/workflows/db.yml", "jobs:\n  db:\n    services:\n      postgres:\n        image: postgres:18\n")
    _commit(repo, "Add a database job")
    _fails_with(repo, capsys, ".github/workflows/db.yml:5: image without @sha256: postgres:18")


def test_a_workflow_docker_run_without_a_digest_fails(repo, capsys):
    _write(repo, ".github/workflows/scan.yml", "jobs:\n  scan:\n    steps:\n      - run: |\n          docker run --rm \\\n            alpine:3 true\n")
    _commit(repo, "Add a scan job")
    _fails_with(repo, capsys, ".github/workflows/scan.yml:5: docker run without an image @sha256:")


# --- modes and line endings ------------------------------------------------------------------------------------------


def test_a_script_without_the_executable_bit_fails(repo, capsys):
    _write(repo, "scripts/deploy.sh", "#!/usr/bin/env bash\necho deploy\n")
    _commit(repo, "Add a script")
    _fails_with(repo, capsys, "scripts/deploy.sh: mode 100644 in git, not 100755")


@pytest.mark.parametrize(("content", "kind"), [(b"one\r\ntwo\r\n", "CRLF"), (b"one\ntwo\r\n", "mixed")])
def test_crlf_and_mixed_line_endings_fail(repo, capsys, content, kind):
    _write(repo, "notes.txt", content)
    _commit(repo, "Add a text file")
    _fails_with(repo, capsys, f"notes.txt: {kind} line endings in the index")


# --- references to the private working notes ---------------------------------------------------------------------------

REFERENCES = [
    "D" + "-167",
    "T" + "-08",
    "R" + "-04",
    "design " + "\u00a7" + "9",
    "\u00a7" + "13",
    "amend" + "ment 14",
    "deci" + "sion 5",
    "notes" + "/explain.md",
    "T" + "-08b",
    "Q" + "-55",
    "K" + "-03",
    "E" + "-02",
    "Amend" + "ment 3",
    "Deci" + "sion 5",
    "DESIGN " + "\u00a7" + "9",
    "../" + "notes",
]


@pytest.mark.parametrize("reference", REFERENCES)
def test_a_note_reference_in_a_tracked_file_fails(repo, capsys, reference):
    _write(repo, "src/app.py", f"# The limit comes from {reference}.\nLIMIT = 5\n")
    _commit(repo, "Add the app")
    code, lines = _check(repo, capsys)
    assert code == 1 and any(line.startswith("src/app.py:1: refers to the private working notes: ") for line in lines), lines


def test_a_note_reference_in_a_commit_message_since_main_fails(repo, capsys):
    _git(repo, "switch", "-q", "-c", "feature")
    _write(repo, "src/app.py", "LIMIT = 5\n")
    _commit(repo, "Add the limit (" + "T" + "-08)")
    _write(repo, "src/app.py", "LIMIT = 6\n")
    _commit(repo, "Raise the limit")
    code, lines = _check(repo, capsys)
    commit = _git(repo, "rev-parse", "--short", "HEAD~1").strip()
    assert code == 1 and f"commit {commit}: the message: refers to the private working notes: " + "T" + "-08" in lines, lines
    assert lines[-1] == "check_repo: 8 tracked files, 1 scripts, 2 commits since main (messages and files), 1 problems"


def test_main_s_own_messages_are_not_checked(repo, capsys):
    _write(repo, "src/app.py", "LIMIT = 5\n")
    _commit(repo, "Add the limit (" + "D" + "-30)")  # on main: before this rule, out of its range
    code, lines = _check(repo, capsys)
    assert code == 0, lines


def test_origin_main_is_the_base_when_there_is_no_main(repo, capsys):
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    _git(repo, "branch", "-q", "-m", "main", "feature")
    _write(repo, "src/app.py", "LIMIT = 5\n")
    _commit(repo, "See " + "notes" + "/plan.md")
    code, lines = _check(repo, capsys)
    assert code == 1 and lines[-1] == "check_repo: 8 tracked files, 1 scripts, 1 commits since origin/main (messages and files), 1 problems"


def test_a_reference_that_a_later_commit_removes_still_fails(repo, capsys):
    _git(repo, "switch", "-q", "-c", "feature")
    _write(repo, "src/app.py", "LIMIT = 5  # see " + "D" + "-30\n")
    _commit(repo, "Add the limit")
    _write(repo, "src/app.py", "LIMIT = 5\n")
    _commit(repo, "Tidy the comment")
    code, lines = _check(repo, capsys)
    commit = _git(repo, "rev-parse", "--short", "HEAD~1").strip()
    assert code == 1 and lines[:-1] == [f"commit {commit}: src/app.py:1: refers to the private working notes: " + "D" + "-30"], lines
    assert lines[-1] == "check_repo: 8 tracked files, 1 scripts, 2 commits since main (messages and files), 1 problems"


def test_a_reference_in_the_last_commit_is_reported_once(repo, capsys):
    _git(repo, "switch", "-q", "-c", "feature")
    _write(repo, "src/app.py", "LIMIT = 5  # see " + "D" + "-30\n")
    _commit(repo, "Add the limit")
    code, lines = _check(repo, capsys)
    assert code == 1 and lines[:-1] == ["src/app.py:1: refers to the private working notes: " + "D" + "-30"], lines


def test_a_reference_committed_and_then_removed_only_in_the_working_tree_fails(repo, capsys):
    _git(repo, "switch", "-q", "-c", "feature")
    _write(repo, "src/app.py", "LIMIT = 5  # see " + "D" + "-30\n")
    _commit(repo, "Add the limit")
    _write(repo, "src/app.py", "LIMIT = 5\n")  # not committed: the commit still holds the reference
    code, lines = _check(repo, capsys)
    commit = _git(repo, "rev-parse", "--short", "HEAD").strip()
    assert code == 1 and lines[:-1] == [f"commit {commit}: src/app.py:1: refers to the private working notes: " + "D" + "-30"], lines


def test_main_s_own_history_is_not_checked(repo, capsys):
    _write(repo, "src/app.py", "LIMIT = 5  # see " + "D" + "-30\n")
    _commit(repo, "Add the limit")  # on main: published already, out of the rule's range
    _write(repo, "src/app.py", "LIMIT = 5\n")
    _commit(repo, "Tidy the comment")
    code, lines = _check(repo, capsys)
    assert code == 0, lines


def test_a_binary_file_in_the_history_is_skipped(repo, capsys):
    _git(repo, "switch", "-q", "-c", "feature")
    _write(repo, "img/logo.bin", b"\0" + ("D" + "-30").encode())
    _commit(repo, "Add a logo")
    _write(repo, "img/logo.bin", b"\0\1")
    _commit(repo, "Shrink the logo")
    code, lines = _check(repo, capsys)
    assert code == 0, lines


# --- AWS account IDs --------------------------------------------------------------------------------------------------

ACCOUNT = "9988" + "7766" + "5544"  # built from parts, so that this file passes the rule
FOUND = "a number of 12 digits, maybe an AWS account ID (use 111122223333 in examples)"


@pytest.mark.parametrize("text", [ACCOUNT, f"arn:aws:iam::{ACCOUNT}:role/x", f"id-{ACCOUNT}.", f"key_{ACCOUNT}"])
def test_an_account_id_in_a_tracked_file_fails_without_being_printed(repo, capsys, text):
    _write(repo, "infra/main.tf", f"# {text}\n")
    _commit(repo, "Add a root")
    code, lines = _check(repo, capsys)
    assert code == 1 and lines[0] == f"infra/main.tf:1: {FOUND}", lines
    assert ACCOUNT not in "\n".join(lines)


def test_an_account_id_in_an_earlier_commit_or_a_message_fails(repo, capsys):
    _git(repo, "switch", "-q", "-c", "feature")
    _write(repo, "infra/main.tf", f"# {ACCOUNT}\n")
    _commit(repo, "Add a root")
    _write(repo, "infra/main.tf", "# no ID\n")
    _commit(repo, f"Remove {ACCOUNT}")
    code, lines = _check(repo, capsys)
    first, second = (_git(repo, "rev-parse", "--short", ref).strip() for ref in ("HEAD~1", "HEAD"))
    assert code == 1 and sorted(lines[:-1]) == sorted([f"commit {second}: the message: {FOUND}",
                                                       f"commit {first}: infra/main.tf:1: {FOUND}"]), lines  # fmt: skip


# --- the history itself -----------------------------------------------------------------------------------------------


def test_require_history_fails_without_main_or_origin_main(repo, capsys):
    assert _check(repo, capsys, require_history=True)[0] == 0  # main is here
    _git(repo, "branch", "-q", "-m", "main", "trunk")
    code, lines = _check(repo, capsys, require_history=True)
    assert code == 1 and lines[0].startswith("history not checked: neither main nor origin/main"), lines


def test_without_main_or_origin_main_the_history_check_is_skipped_with_a_line(repo, capsys):
    _git(repo, "branch", "-q", "-m", "main", "trunk")  # as in a shallow CI checkout of a pull request
    code, lines = _check(repo, capsys)
    assert code == 0, lines
    assert lines[0].startswith("check_repo: history not checked: neither main nor origin/main")
    assert lines[-1] == "check_repo: 7 tracked files, 1 scripts, no history, 0 problems"
