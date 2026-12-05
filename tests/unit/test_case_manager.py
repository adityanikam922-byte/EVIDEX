"""Unit tests for EVIDEX case management."""

import sqlite3
from pathlib import Path

from evidex.core.case_manager import CASE_SUBFOLDERS, create_case


def test_create_case_creates_folders_and_db(tmp_path: Path) -> None:
    record = create_case(
        title="Sample Mobile Case",
        investigator="Aditya",
        base_dir=tmp_path,
        notes="Initial test case",
    )

    assert record.case_id == "CASE_0001"
    assert record.case_dir.exists()
    for folder in CASE_SUBFOLDERS:
        assert (record.case_dir / folder).is_dir()

    assert record.db_path.exists()
    with sqlite3.connect(record.db_path) as conn:
        row = conn.execute(
            "SELECT case_id, title, investigator, notes FROM case_info WHERE case_id = ?",
            ("CASE_0001",),
        ).fetchone()

    assert row == ("CASE_0001", "Sample Mobile Case", "Aditya", "Initial test case")


def test_next_case_id_increments(tmp_path: Path) -> None:
    first = create_case(title="First", investigator="Aditya", base_dir=tmp_path)
    second = create_case(title="Second", investigator="Aditya", base_dir=tmp_path)

    assert first.case_id == "CASE_0001"
    assert second.case_id == "CASE_0002"