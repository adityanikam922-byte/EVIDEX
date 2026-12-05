"""Unit tests for EVIDEX forensic text search and timeline builder."""

from pathlib import Path

from evidex.core.case_manager import create_case
from evidex.core.integrity import record_custody_event
from evidex.core.search_engine import search_directory_text
from evidex.core.timeline import build_case_timeline


def test_search_directory_text_skips_ignored_dirs(tmp_path: Path) -> None:
    evidence_log = tmp_path / "syslog.log"
    evidence_log.write_text("2026-12-04 INFO session opened for user admin\n", encoding="utf-8")

    ignored_dir = tmp_path / ".venv" / "lib"
    ignored_dir.mkdir(parents=True)
    (ignored_dir / "notes.txt").write_text("user admin inside ignored dir\n", encoding="utf-8")

    hits = search_directory_text(tmp_path, query="ADMIN")
    assert len(hits) == 1
    assert hits[0].file_path == str(evidence_log)
    assert hits[0].line_number == 1


def test_build_case_timeline_includes_custody_and_files(tmp_path: Path) -> None:
    case_rec = create_case(title="Timeline Case", investigator="Aditya", base_dir=tmp_path)
    sample = case_rec.case_dir / "Original_Acquisition" / "sample.txt"
    sample.write_text("evidence payload", encoding="utf-8")

    record_custody_event(
        db_path=case_rec.db_path,
        case_id=case_rec.case_id,
        investigator="Aditya",
        action="ACQUIRED",
        target_path=str(sample),
        sha256="abc123",
        details="Sample acquired",
    )

    events = build_case_timeline(case_rec.case_dir, db_path=case_rec.db_path)
    assert len(events) >= 2
    sources = {ev.source for ev in events}
    assert "FILE_MTIME" in sources
    assert "CHAIN_OF_CUSTODY" in sources