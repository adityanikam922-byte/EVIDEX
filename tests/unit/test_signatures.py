"""Unit tests for EVIDEX file signature detection and metadata inspection."""

from pathlib import Path

import pytest

from evidex.core.signatures import detect_signature, inspect_file


def test_detect_png_and_mismatch(tmp_path: Path) -> None:
    disguised = tmp_path / "hidden.txt"
    disguised.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)

    detected_type, mime_type, _ = detect_signature(disguised)
    report = inspect_file(disguised)

    assert detected_type == "PNG Image"
    assert mime_type == "image/png"
    assert report.declared_extension == ".txt"
    assert report.extension_mismatch is True


def test_detect_sqlite_matching_extension(tmp_path: Path) -> None:
    db_file = tmp_path / "evidence.db"
    db_file.write_bytes(b"SQLite format 3\x00" + b"\x00" * 32)

    report = inspect_file(db_file)
    assert report.detected_type == "SQLite Database"
    assert report.declared_extension == ".db"
    assert report.extension_mismatch is False


def test_inspect_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        inspect_file(tmp_path / "does_not_exist.bin")