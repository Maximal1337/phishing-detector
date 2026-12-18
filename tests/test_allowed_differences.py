"""The intended differences between the Flask app and the Spring Boot API are one table, kept in two places: the
README (under "Phase 1: intended differences from the Flask app") and contract_tests/allowed_differences.md. Both
must hold the same rows, word for word, numbered 1..N without gaps, and the README's count must match."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
ALLOWED = ROOT / "contract_tests" / "allowed_differences.md"

if not README.exists():  # the test runner image copies the code and tests, not the README; CI's tests job has both
    pytest.skip("README.md is not in this checkout", allow_module_level=True)
README_HEADING = "### Phase 1: intended differences from the Flask app"
HEADER = "| # | Difference | Where the suite checks it |"


def first_table(lines: list[str]) -> list[str]:
    """The lines of the first Markdown table in `lines`, header and separator included, trailing spaces removed."""
    table: list[str] = []
    for line in lines:
        if line.startswith("|"):
            table.append(line.rstrip())
        elif table:
            break
    return table


def readme_section() -> list[str]:
    """The README lines from the differences heading to the next heading."""
    lines = README.read_text(encoding="utf-8").splitlines()
    start = lines.index(README_HEADING) + 1
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("#")), len(lines))
    return lines[start:end]


def rows(table: list[str]) -> list[str]:
    assert table[0] == HEADER, table[0]
    assert re.fullmatch(r"\|(-+\|){3}", table[1]), table[1]
    return table[2:]


def number(row: str) -> int:
    match = re.match(r"\| (\d+) \| ", row)
    assert match, f"a row without a number: {row}"
    return int(match.group(1))


def test_the_readme_and_allowed_differences_hold_the_same_table():
    readme = rows(first_table(readme_section()))
    allowed = rows(first_table(ALLOWED.read_text(encoding="utf-8").splitlines()))
    assert readme, "no table under the README heading"
    for index, (in_readme, in_allowed) in enumerate(zip(readme, allowed), 1):
        assert in_readme == in_allowed, f"row {index} differs:\nREADME:  {in_readme}\nallowed: {in_allowed}"
    assert len(readme) == len(allowed), f"README has {len(readme)} rows, allowed_differences.md {len(allowed)}"


def test_rows_are_numbered_from_1_without_gaps():
    for table in (first_table(readme_section()), first_table(ALLOWED.read_text(encoding="utf-8").splitlines())):
        numbers = [number(row) for row in rows(table)]
        assert numbers == list(range(1, len(numbers) + 1)), numbers


def test_every_row_has_three_cells():
    for row in rows(first_table(ALLOWED.read_text(encoding="utf-8").splitlines())):
        # Cells are split on " | "; a pipe inside a cell would shift the "Where" column.
        cells = row.strip("|").split(" | ")
        assert len(cells) == 3 and all(cell.strip() for cell in cells), row


def test_the_readme_count_matches_the_table():
    section = "\n".join(readme_section())
    counts = re.findall(r"these\s+(\d+)\s+differences", section)
    assert counts, "the README section doesn't say how many differences there are"
    total = len(rows(first_table(readme_section())))
    assert [int(count) for count in counts] == [total] * len(counts), (counts, total)
