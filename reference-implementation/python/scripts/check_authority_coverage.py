"""Enforce line coverage independently for each authority-related production module."""

import json
from pathlib import Path
import sys

SOURCE_FILES = (
    "a2cn/authority.py",
    "a2cn/client.py",
    "a2cn/server.py",
    "a2cn/session.py",
    "mcp_server.py",
)
MINIMUM_PERCENT = 95.0


def coverage_failures(report: dict) -> list[str]:
    """Return a clear failure for every absent or insufficiently covered source."""
    files = {name.replace("\\", "/"): value for name, value in report.get("files", {}).items()}
    failures = []
    for name in SOURCE_FILES:
        entry = files.get(name)
        if entry is None:
            failures.append(f"{name}: missing from coverage report")
            continue
        summary = entry["summary"]
        total = summary["num_statements"]
        covered = summary["covered_lines"]
        percent = 100 * covered / total if total else 0.0
        if percent < MINIMUM_PERCENT:
            failures.append(f"{name}: {percent:.2f}% < {MINIMUM_PERCENT:.2f}%")
    return failures


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_authority_coverage.py COVERAGE_JSON", file=sys.stderr)
        return 2
    report = json.loads(Path(sys.argv[1]).read_text())
    failures = coverage_failures(report)
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(f"All {len(SOURCE_FILES)} authority-related modules have at least {MINIMUM_PERCENT:.0f}% line coverage.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
