"""Unit tests for EVIDEX case listing and summary reporting."""

from pathlib import Path

import pytest

from evidex.core.case_manager import create_case, get_case_summary, list_cases


def test_list_cases_and_get_case_summary_counts(tmp_path: Path) -> None:
    c1 = create_case(title="First Case", investigator="Aditya", base_dir=tmp_path, notes="Alpha")
    c2 = create_case(title="Second Case", investigator="Aditya", base_dir=tmp_path, notes="Beta")

    (c1.case_dir / "Original_Acquisition" / "ev1.bin").write_bytes(b"123")
    (c1.case_dir / "Recovered_Data" / "carved1.png").write_bytes(b"456")

    cases = list_cases(base_dir=tmp_path)
    assert [item.case_id for item in cases] == [c1.case_id, c2.case_id]

    summary = get_case_summary(c1.case_dir)
    assert summary.case_id == c1.case_id
    assert summary.title == "First Case"
    assert summary.notes == "Alpha"
    assert summary.original_files_count == 1
    assert summary.recovered_files_count == 1


def test_get_case_summary_missing_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        get_case_summary(tmp_path / "CASE_4040")