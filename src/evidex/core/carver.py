"""Signature-based binary file carver for EVIDEX."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from evidex.core.integrity import record_custody_event

_CARVE_RULES: tuple[tuple[str, bytes, bytes, str], ...] = (
    ("PNG Image", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", ".png"),
    ("JPEG Image", b"\xff\xd8\xff", b"\xff\xd9", ".jpg"),
    ("PDF Document", b"%PDF-", b"%%EOF", ".pdf"),
    ("ZIP Archive", b"PK\x03\x04", b"PK\x05\x06", ".zip"),
)

_SQLITE_HEADER = b"SQLite format 3\x00"
_VALID_SQLITE_PAGE_SIZES = frozenset({512, 1024, 2048, 4096, 8192, 16384, 32768, 65536})


@dataclass(frozen=True)
class CarvedArtifact:
    """Metadata describing a single carved file written to Recovered_Data."""

    file_type: str
    start_offset: int
    end_offset: int
    size_bytes: int
    output_path: str
    sha256: str


def _resolve_case_db(case_dir: Path) -> tuple[str, Path]:
    """Validate a case directory and return (case_id, path_to_case_db)."""
    resolved_case = case_dir.expanduser().resolve()
    if not resolved_case.is_dir():
        raise FileNotFoundError(f"Case directory does not exist: {resolved_case}")

    db_path = resolved_case / "Case_Information" / "case.db"
    if not db_path.is_file():
        raise FileNotFoundError(f"Case database not found: {db_path}")

    return resolved_case.name, db_path


def _carve_sqlite_spans(data: bytes) -> list[tuple[int, int]]:
    """Return (start, end) byte spans for embedded SQLite 3 databases."""
    spans: list[tuple[int, int]] = []
    search_pos = 0
    while True:
        start = data.find(_SQLITE_HEADER, search_pos)
        if start == -1 or start + 100 > len(data):
            break

        raw_page_size = int.from_bytes(data[start + 16 : start + 18], "big")
        page_size = 65536 if raw_page_size == 1 else raw_page_size
        page_count = int.from_bytes(data[start + 28 : start + 32], "big")

        if page_size not in _VALID_SQLITE_PAGE_SIZES or page_count < 1:
            search_pos = start + len(_SQLITE_HEADER)
            continue

        total_bytes = page_size * page_count
        end = start + total_bytes
        if end > len(data):
            search_pos = start + len(_SQLITE_HEADER)
            continue

        spans.append((start, end))
        search_pos = end

    return spans


def carve_file_signatures(
    source_path: Path,
    case_dir: Path,
    investigator: str = "Investigator",
    log_custody: bool = True,
) -> list[CarvedArtifact]:
    """Scan a binary/image for known headers/footers and write to Recovered_Data."""
    resolved_source = source_path.expanduser().resolve()
    if not resolved_source.is_file():
        raise FileNotFoundError(f"Source file does not exist: {resolved_source}")

    case_id, db_path = _resolve_case_db(case_dir)
    recovered_dir = case_dir.expanduser().resolve() / "Recovered_Data"
    recovered_dir.mkdir(parents=True, exist_ok=True)

    data = resolved_source.read_bytes()
    raw_matches: list[tuple[int, int, str, str]] = []

    for file_type, header, footer, ext in _CARVE_RULES:
        search_pos = 0
        while True:
            start = data.find(header, search_pos)
            if start == -1:
                break

            footer_start = data.find(footer, start + len(header))
            if footer_start == -1:
                break

            end = footer_start + len(footer)
            # ZIP EOCD record ends after a 22-byte header plus a 2-byte comment length.
            if file_type == "ZIP Archive" and end + 20 <= len(data):
                comment_len = int.from_bytes(data[end + 18 : end + 20], "little")
                end = min(len(data), end + 20 + comment_len)

            raw_matches.append((start, end, file_type, ext))
            search_pos = end

    for start, end in _carve_sqlite_spans(data):
        raw_matches.append((start, end, "SQLite Database", ".sqlite"))

    raw_matches.sort(key=lambda item: item[0])

    carved: list[CarvedArtifact] = []
    for counter, (start, end, file_type, ext) in enumerate(raw_matches, start=1):
        chunk = data[start:end]
        digest = hashlib.sha256(chunk).hexdigest()

        out_name = f"carved_{counter:04d}_{start}_{end}{ext}"
        out_path = recovered_dir / out_name
        out_path.write_bytes(chunk)

        carved.append(
            CarvedArtifact(
                file_type=file_type,
                start_offset=start,
                end_offset=end,
                size_bytes=len(chunk),
                output_path=str(out_path.resolve()),
                sha256=digest,
            )
        )

    if log_custody and carved:
        record_custody_event(
            db_path=db_path,
            case_id=case_id,
            investigator=investigator,
            action="FILE_CARVED",
            target_path=str(resolved_source),
            sha256=carved[0].sha256,
            details=f"Carved {len(carved)} artifact(s) into Recovered_Data",
        )

    return carved