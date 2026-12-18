"""Repository rules that CI's "supply" job and scripts/ci_local.sh check (README, CI):

- every FROM in a Dockerfile is pinned by @sha256:, except `scratch` and an earlier stage of the same file;
- every image: in a compose file is pinned by @sha256:, except in a service that builds the image (`build:`) or
  never pulls it (`pull_policy: never`);
- in a workflow, every image: and every image given to `docker run` is pinned by @sha256:, and every uses: is a full
  40-hex commit SHA;
- backend/gradlew, scripts/*.sh and db/init/*.sh are executable in git (100755), whatever the checkout's OS;
- no file in the index has CRLF or mixed line endings, except *.bat (.gitattributes);
- no tracked file, and no commit message since main, refers to the private working notes, which are not part of this
  repository (their ids and section numbers mean nothing here).

    python scripts/check_repo.py      exit 1 and one line per problem when a rule is broken

Standard library and git only.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# References to the private working notes: their ids (a letter, a hyphen, 2 or 3 digits), section signs, numbered
# amendments and decisions, and paths into them. Written so that this file doesn't match its own rule.
NOTES_REFERENCE = re.compile(
    "|".join((
        r"\b[DTR]-[0-9]{2,3}\b",
        "design \u00a7",  # the section sign as an escape, so this line doesn't match itself
        "\u00a7 ?[0-9]",
        "amendment [0-9]",
        r"\bdecision [0-9]",
        "notes" + "/",
    ))
)  # fmt: skip
MESSAGE_BASES = ("main", "origin/main")  # the commit messages checked are those of <base>..HEAD
EXECUTABLE = re.compile(r"backend/gradlew|(scripts|db/init)/[^/]+\.sh")


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True, encoding="utf-8").stdout


def tracked(root: Path) -> list[str]:
    return [name for name in git(root, "ls-files", "-z").split("\0") if name]


def _content(line: str) -> bool:
    return bool(line.strip()) and not line.lstrip().startswith("#")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def dockerfile_problems(name: str, text: str) -> list[str]:
    """FROM lines without a digest. `--platform=...` flags are skipped; a stage alias is matched case-insensitively,
    as Docker does. Lines continued from a previous line and heredoc bodies are not instructions. Comment and blank
    lines are dropped before continued lines are joined, so they neither continue nor end an instruction, and a
    heredoc opens only in RUN, COPY or ADD, at a word that starts with << (not in `$((1<<2))`)."""
    problems, stages, heredoc, continued, instruction = [], set(), None, False, ""
    for number, line in enumerate(text.splitlines(), 1):
        if heredoc:
            heredoc = None if line.strip() == heredoc else heredoc
            continue
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        was_continued = continued
        continued = line.rstrip().endswith("\\")
        if not was_continued:
            instruction = words[0].upper()
        opened = re.search(r"(?:^|\s)<<-?[\"']?(\w+)[\"']?", line)
        if opened and instruction in ("RUN", "COPY", "ADD"):
            heredoc = opened.group(1)
        if was_continued or instruction != "FROM":
            continue
        arguments = [word for word in words[1:] if not word.startswith("--")]
        if not arguments:
            problems.append(f"{name}:{number}: FROM without an image")
            continue
        image = arguments[0]
        if "@sha256:" not in image and image.lower() != "scratch" and image.lower() not in stages:
            problems.append(f"{name}:{number}: FROM without @sha256: {image}")
        if len(arguments) >= 3 and arguments[1].upper() == "AS":
            stages.add(arguments[2].lower())
    return problems


def _mapping_keys(lines: list[str], index: int) -> dict[str, str]:
    """The keys and plain values of the block-style YAML mapping that holds lines[index]."""
    indent = _indent(lines[index])
    start, end = index, index
    while start > 0 and (not _content(lines[start - 1]) or _indent(lines[start - 1]) >= indent):
        start -= 1
    while end + 1 < len(lines) and (not _content(lines[end + 1]) or _indent(lines[end + 1]) >= indent):
        end += 1
    keys = {}
    for line in lines[start : end + 1]:
        match = re.match(r"\s*([\w.-]+):\s*(.*?)\s*(?:#.*)?$", line)
        if _content(line) and _indent(line) == indent and match:
            keys[match.group(1)] = match.group(2).strip("'\"")
    return keys


def compose_problems(name: str, text: str) -> list[str]:
    """image: lines without a digest, unless their service builds the image or never pulls it: compose would
    otherwise try to pull a local name such as phishdet-... from Docker Hub."""
    problems, lines = [], text.splitlines()
    for number, line in enumerate(lines, 1):
        match = re.match(r"\s*image:\s*[\"']?([^\s\"'#]+)", line)
        if not match or "@sha256:" in match.group(1):
            continue
        keys = _mapping_keys(lines, number - 1)
        if "build" not in keys and keys.get("pull_policy") != "never":
            problems.append(f"{name}:{number}: image without @sha256: {match.group(1)} (no build: or pull_policy: never)")
    return problems


def workflow_problems(name: str, text: str) -> list[str]:
    """uses: not pinned to a commit SHA, and image: or docker run without a digest. A command continued with a
    backslash is read as one line, so the image may sit on a later line than `docker run`."""
    problems, lines = [], text.splitlines()
    for number, line in enumerate(lines, 1):
        uses = re.match(r"\s*-?\s*uses:\s*(\S+)", line)
        if uses and not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", uses.group(1)):
            problems.append(f"{name}:{number}: uses: is not pinned to a 40-hex SHA: {uses.group(1)}")
        image = re.match(r"\s*-?\s*image:\s*[\"']?([^\s\"'#]+)", line)
        if image and "@sha256:" not in image.group(1):
            problems.append(f"{name}:{number}: image without @sha256: {image.group(1)}")
    command, first = "", 0
    for number, line in enumerate(lines, 1):
        if not command and not _content(line):
            continue
        command, first = command + " " + line.rstrip().removesuffix("\\"), first or number
        if line.rstrip().endswith("\\"):
            continue
        if re.search(r"\bdocker\s+run\b", command) and "@sha256:" not in command:
            problems.append(f"{name}:{first}: docker run without an image @sha256:")
        command, first = "", 0
    return problems


def notes_problems(name: str, text: str) -> list[str]:
    return [f"{name}:{number}: refers to the private working notes: {match.group(0)}"
            for number, line in enumerate(text.splitlines(), 1) for match in NOTES_REFERENCE.finditer(line)]  # fmt: skip


def message_base(root: Path) -> str | None:
    for ref in MESSAGE_BASES:
        found = subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], cwd=root, capture_output=True)
        if found.returncode == 0:
            return ref
    return None


def message_problems(root: Path, base: str) -> tuple[int, list[str]]:
    """The number of commits in base..HEAD, and their messages' references to the private working notes."""
    records = [r.strip("\n") for r in git(root, "log", "--format=%h%x00%B%x1e", f"{base}..HEAD").split("\x1e")]
    records = [r for r in records if r]
    problems = []
    for record in records:
        commit, message = record.split("\0", 1)
        problems += [f"commit {commit}: the message refers to the private working notes: {m.group(0)}"
                     for m in NOTES_REFERENCE.finditer(message)]  # fmt: skip
    return len(records), problems


def main(root: Path = ROOT) -> int:
    if hasattr(sys.stdout, "reconfigure"):  # a console that can't show a character must not stop the check
        sys.stdout.reconfigure(errors="backslashreplace")
    problems: list[str] = []
    files = tracked(root)

    for name in files:
        path = root / name
        if not path.is_file():  # deleted in the working tree, or a submodule
            continue
        data = path.read_bytes()
        if b"\0" in data:  # binary
            continue
        text = data.decode("utf-8", "replace")
        if Path(name).name.endswith("Dockerfile"):  # Dockerfile, backend/Dockerfile, tests.Dockerfile, ...
            problems += dockerfile_problems(name, text)
        if re.search(r"(^|/)(docker-)?compose[^/]*\.ya?ml$", name):
            problems += compose_problems(name, text)
        if name.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
            problems += workflow_problems(name, text)
        problems += notes_problems(name, text)

    executables = [n for n in files if EXECUTABLE.fullmatch(n)]
    modes = {}
    if executables:
        for entry in git(root, "ls-files", "-s", "-z", "--", *executables).split("\0"):
            if entry:  # "100755 <blob> 0\t<path>"
                meta, name = entry.split("\t", 1)
                modes[name] = meta.split()[0]
    for name in executables:
        if modes.get(name) != "100755":
            problems.append(f"{name}: mode {modes.get(name)} in git, not 100755")

    for entry in git(root, "ls-files", "--eol", "-z").split("\0"):  # "i/lf    w/lf    attr/text=auto eol=lf\t<path>"
        if not entry:
            continue
        info, name = entry.split("\t", 1)
        index_eol = info.split()[0]
        if index_eol in ("i/crlf", "i/mixed") and not name.endswith(".bat"):
            problems.append(f"{name}: {'CRLF' if index_eol == 'i/crlf' else 'mixed'} line endings in the index")

    base = message_base(root)
    if base:
        commits, message_found = message_problems(root, base)
        problems += message_found
        messages = f"{commits} commit messages since {base}"
    else:
        print("check_repo: commit messages not checked: neither main nor origin/main is in this clone (a shallow CI checkout)")
        messages = "no commit messages"

    for problem in problems:
        print(problem)
    print(f"check_repo: {len(files)} tracked files, {len(executables)} scripts, {messages}, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
