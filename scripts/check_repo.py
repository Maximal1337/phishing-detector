"""Repository rules that CI's "supply" job and scripts/ci_local.sh check (README, CI):

- every FROM in a Dockerfile and every image: in a compose file is pinned by @sha256:;
- every uses: in a workflow is a full 40-hex commit SHA;
- backend/gradlew, scripts/*.sh and db/init/*.sh are executable in git (100755), whatever the checkout's OS;
- no file in the index has CRLF line endings, except *.bat (.gitattributes).

    python scripts/check_repo.py      exit 1 and one line per problem when a rule is broken

Standard library and git only.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def tracked() -> list[str]:
    return git("ls-files").splitlines()


def main() -> int:
    problems: list[str] = []
    files = tracked()

    for name in files:
        path = ROOT / name
        if Path(name).name.endswith("Dockerfile"):  # Dockerfile, backend/Dockerfile, tests.Dockerfile, ...
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                match = re.match(r"\s*FROM\s+(\S+)", line, re.IGNORECASE)
                if match and "@sha256:" not in match.group(1) and not re.match(r"^[a-z]+$", match.group(1)):
                    problems.append(f"{name}:{number}: FROM without @sha256: {match.group(1)}")
        if re.search(r"(^|/)(docker-)?compose[^/]*\.ya?ml$", name):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                match = re.match(r"\s*image:\s*(\S+)", line)
                if match and "@sha256:" not in match.group(1) and not match.group(1).startswith(("phishdet-", "phishdet:")):
                    problems.append(f"{name}:{number}: image without @sha256: {match.group(1)}")
        if name.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                match = re.match(r"\s*-?\s*uses:\s*(\S+)", line)
                if match and not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", match.group(1)):
                    problems.append(f"{name}:{number}: uses: is not pinned to a 40-hex SHA: {match.group(1)}")

    executables = [n for n in files if n == "backend/gradlew" or re.fullmatch(r"(scripts|db/init)/[^/]+\.sh", n)]
    modes = {line.split("\t")[1]: line.split()[0] for line in git("ls-files", "-s", *executables).splitlines()}
    for name in executables:
        if modes.get(name) != "100755":
            problems.append(f"{name}: mode {modes.get(name)} in git, not 100755")

    for line in git("ls-files", "--eol").splitlines():  # "i/lf    w/lf    attr/text=auto eol=lf\t<path>"
        info, name = line.split("\t", 1)
        index_eol = info.split()[0]
        if "crlf" in index_eol and not name.endswith(".bat"):
            problems.append(f"{name}: CRLF line endings in the index")

    for problem in problems:
        print(problem)
    print(f"check_repo: {len(files)} tracked files, {len(executables)} scripts, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
