"""File signature (magic-byte) detection and metadata inspection for EVIDEX."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

_SIGNATURES: tuple[tuple[bytes, int, str, str, tuple[str, ...]], ...] = (
    (b"\x89PNG\r\n\x1a\n", 0, "PNG Image", "image/png", (".png",)),
    (b"\xff\xd8\xff", 0, "JPEG Image", "image/jpeg", (".jpg", ".jpeg")),
    (b"%PDF-", 0, "PDF Document", "application/pdf", (".pdf",)),
    (
        b"PK\x03\x04",
        0,
        "ZIP Archive",
        "application/zip",
        (".zip", ".docx", ".xlsx", ".pptx", ".apk", ".jar"),
    ),
    (b"\x1f\x8b", 0, "GZIP Archive", "application/gzip", (".gz", ".gzip", ".tgz")),
    (b"ustar", 257, "TAR Archive", "application/x-tar", (".tar",)),
    (b"\x7fELF", 0, "ELF Executable", "application/x-elf", ("", ".elf", ".bin", ".so")),
    (
        b"MZ",
        0,
        "Windows PE Executable",
        "application/vnd.microsoft.portable-executable",
        (".exe", ".dll", ".sys", ".bin"),
    ),
    (
        b"SQLite format 3\x00",
        0,
        "SQLite Database",
        "application/vnd.sqlite3",
        (".db", ".sqlite", ".sqlite3", ".db3"),
    ),
    (b"Rar!\x1a\x07", 0, "RAR Archive", "application/vnd.rar", (".rar",)),
    (b"7z\xbc\xaf'\x1c", 0, "7-Zip Archive", "application/x-7z-compressed", (".7z",)),
)


@dataclass(frozen=True)
class FileInspectionReport:
    """Result of inspecting a file's signature, extension, and filesystem metadata."""

    path: str
    detected_type: str
    mime_type: str
    declared_extension: str
    size_bytes: int
    modified_utc: str
    extension_mismatch: bool


def _match_header_bytes(header: bytes) -> tuple[str, str, tuple[str, ...]]:
    """Match a leading byte buffer against known EVIDEX forensic file signatures."""
    for magic, offset, label, mime, exts in _SIGNATURES:
        if len(header) >= offset + len(magic) and header[offset : offset + len(magic)] == magic:
            return (label, mime, exts)
    return ("Unknown / Raw Data", "application/octet-stream", ())


def _max_header_bytes() -> int:
    """Return the minimum number of leading bytes needed to test all signatures."""
    return max((offset + len(magic) for magic, offset, _, _, _ in _SIGNATURES), default=0)


def detect_signature(target: Path | str | bytes) -> tuple[str, str, tuple[str, ...]]:
    """Detect file signature from a file path or raw header bytes."""
    if isinstance(target, bytes):
        return _match_header_bytes(target)

    resolved = Path(target).expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Target file does not exist: {resolved}")

    with resolved.open("rb") as handle:
        header = handle.read(_max_header_bytes())
    return _match_header_bytes(header)


def inspect_file(file_path: Path) -> FileInspectionReport:
    """Inspect magic bytes, extension alignment, size, and UTC mtime of a file."""
    resolved = file_path.expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Target file does not exist: {resolved}")

    stat = resolved.stat()
    size_bytes = stat.st_size
    modified_utc = datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat()
    declared_ext = resolved.suffix.lower()

    detected_type, mime_type, expected_exts = detect_signature(resolved)
    mismatch = bool(expected_exts and declared_ext not in expected_exts)

    return FileInspectionReport(
        path=str(resolved),
        detected_type=detected_type,
        mime_type=mime_type,
        declared_extension=declared_ext or "(none)",
        size_bytes=size_bytes,
        modified_utc=modified_utc,
        extension_mismatch=mismatch,
    )