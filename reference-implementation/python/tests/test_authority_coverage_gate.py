"""The coverage gate must reject missing and insufficiently covered files."""

from scripts.check_authority_coverage import SOURCE_FILES, coverage_failures


def _report(covered):
    return {"files": {name: {"summary": {"covered_lines": covered, "num_statements": 100}} for name in SOURCE_FILES}}


def test_gate_accepts_each_file_at_the_threshold():
    assert coverage_failures(_report(95)) == []


def test_gate_rejects_every_file_below_the_threshold():
    failures = coverage_failures(_report(94))
    assert len(failures) == len(SOURCE_FILES)
    assert all("94.00%" in failure for failure in failures)


def test_gate_rejects_a_missing_file():
    report = _report(100)
    del report["files"][SOURCE_FILES[0]]
    assert coverage_failures(report) == [f"{SOURCE_FILES[0]}: missing from coverage report"]
