"""Unit tests for EVIDEX SHA-256 hash verification."""

from pathlib import Path

import pytest

from evidex.core.case_manager import create_case
from evidex.core.integrity import compute_sha256, list_custody_events, verify_sha256


def test_verify_sha256_match_and_mismatch_logs_custody(tmp_path: Path) -> None:
    case_rec = create_case(title="Hash Verify Case", investigator="Aditya", base_dir=tmp_path)
    sample = tmp_path / "artifact.bin"
    sample.write_bytes(b"forensic evidence payload")

    digest = compute_sha256(sample)

    ok = verify_sha256(
        file_path=sample,
        expected_sha256=digest.upper(),
        case_id=case_rec.case_id,
        db_path=case_rec.db_path,
        investigator="Aditya",
    )
    assert ok.matched is True
    assert ok.actual_sha256 == digest

    bad = verify_sha256(
        file_path=sample,
        expected_sha256="0" * 64,
        case_id=case_rec.case_id,
        db_path=case_rec.db_path,
        investigator="Aditya",
    )
    assert bad.matched is False

    events = list_custody_events(case_rec.db_path)
    actions = [ev.action for ev in events]
    assert "HASH_VERIFIED" in actions
    assert "HASH_MISMATCH" in actions


def test_verify_sha256_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        verify_sha256(file_path=tmp_path / "missing.bin", expected_sha256="a" * 64)