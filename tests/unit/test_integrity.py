"""Unit tests for EVIDEX SHA-256 hashing and chain-of-custody logging."""

import hashlib
from pathlib import Path

from evidex.core.case_manager import create_case
from evidex.core.integrity import (
    compute_sha256,
    list_custody_events,
    record_custody_event,
    verify_sha256,
)


def test_compute_and_verify_sha256(tmp_path: Path) -> None:
    sample = tmp_path / "evidence.bin"
    payload = b"evidex-forensic-sample-data"
    sample.write_bytes(payload)

    expected = hashlib.sha256(payload).hexdigest()
    digest = compute_sha256(sample)

    assert digest == expected
    assert verify_sha256(sample, expected).matched is True
    assert verify_sha256(sample, "0" * 64).matched is False


def test_record_and_list_custody_events(tmp_path: Path) -> None:
    case_rec = create_case(
        title="Custody Test",
        investigator="Aditya",
        base_dir=tmp_path,
    )

    ev1 = record_custody_event(
        db_path=case_rec.db_path,
        case_id=case_rec.case_id,
        investigator="Aditya",
        action="ACQUIRED",
        target_path="/evidence/disk0.img",
        sha256="abc123",
        details="Read-only acquisition",
    )
    ev2 = record_custody_event(
        db_path=case_rec.db_path,
        case_id=case_rec.case_id,
        investigator="Aditya",
        action="HASHED",
        target_path="/evidence/disk0.img",
        sha256="abc123",
        details="Verified SHA-256",
    )

    events = list_custody_events(case_rec.db_path)
    assert len(events) == 2
    assert events[0].entry_id == ev1.entry_id
    assert events[1].entry_id == ev2.entry_id
    assert events[0].action == "ACQUIRED"
    assert events[1].action == "HASHED"