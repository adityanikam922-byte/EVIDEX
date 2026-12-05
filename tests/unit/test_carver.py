"""Unit tests for EVIDEX signature-based file carving."""

from pathlib import Path

import pytest

from evidex.core.carver import carve_file_signatures
from evidex.core.case_manager import create_case
from evidex.core.integrity import compute_sha256, list_custody_events


def test_carve_png_from_raw_image_and_log_custody(tmp_path: Path) -> None:
    case_rec = create_case(title="Carve Case", investigator="Aditya", base_dir=tmp_path)

    png_blob = b"\x89PNG\r\n\x1a\n" + b"\x01\x02\x03\x04" + b"IEND\xaeB`\x82"
    raw_image = tmp_path / "disk_dump.bin"
    raw_image.write_bytes(b"\x00" * 64 + png_blob + b"\xff" * 32)

    artifacts = carve_file_signatures(
        source_path=raw_image,
        case_dir=case_rec.case_dir,
        investigator="Aditya",
        log_custody=True,
    )

    assert len(artifacts) == 1
    art = artifacts[0]
    assert art.file_type == "PNG Image"
    assert art.start_offset == 64
    assert art.end_offset == 64 + len(png_blob)

    recovered = Path(art.output_path)
    assert recovered.is_file()
    assert recovered.parent == case_rec.case_dir / "Recovered_Data"
    assert recovered.read_bytes() == png_blob
    assert art.sha256 == compute_sha256(recovered)

    events = list_custody_events(case_rec.db_path)
    assert any(ev.action == "FILE_CARVED" for ev in events)


def test_carve_missing_source_raises(tmp_path: Path) -> None:
    case_rec = create_case(title="Carve Error Case", investigator="Aditya", base_dir=tmp_path)
    with pytest.raises(FileNotFoundError):
        carve_file_signatures(
            source_path=tmp_path / "does_not_exist.img",
            case_dir=case_rec.case_dir,
        )