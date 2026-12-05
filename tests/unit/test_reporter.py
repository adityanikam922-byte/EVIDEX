"""Unit tests for EVIDEX Markdown case report generation."""

from pathlib import Path

import pytest

from evidex.core.case_manager import create_case
from evidex.core.integrity import list_custody_events, record_custody_event
from evidex.core.reporter import generate_case_report


def test_generate_case_report_writes_markdown_and_custody(tmp_path: Path) -> None:
    case_rec = create_case(
        title="Report Generation Case",
        investigator="Aditya",
        base_dir=tmp_path,
        notes="Testing report output",
    )
    record_custody_event(
        db_path=case_rec.db_path,
        case_id=case_rec.case_id,
        investigator="Aditya",
        action="SHA256_HASH",
        target_path="/tmp/evidence.bin",
        sha256="abcdef1234567890",
        details="Sample hash",
    )

    report_path = generate_case_report(case_rec.case_dir, log_custody=True)

    assert report_path.exists()
    assert report_path.parent == case_rec.case_dir / "Reports"
    content = report_path.read_text(encoding="utf-8")
    assert "# EVIDEX Forensic Case Report — CASE_0001" in content
    assert "Report Generation Case" in content
    assert "SHA256_HASH" in content

    events = list_custody_events(case_rec.db_path)
    assert any(ev.action == "REPORT_GENERATED" for ev in events)


def test_generate_case_report_missing_case_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        generate_case_report(tmp_path / "CASE_9999")