"""Read-only SQLite database and WAL/journal forensic inspection for EVIDEX."""

from __future__ import annotations

import sqlite3
import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SqliteTableInfo:
    """Metadata and row count for a single SQLite table."""

    name: str
    row_count: int
    columns: list[str]


@dataclass(frozen=True)
class WalHeaderInfo:
    """Parsed header summary for an accompanying SQLite Write-Ahead Log (-wal) file."""

    magic_hex: str
    format_version: int
    page_size: int
    checkpoint_seq: int
    estimated_frames: int


@dataclass(frozen=True)
class SqliteInspectionReport:
    """Inspection report for a SQLite database and its companion files."""

    db_path: str
    size_bytes: int
    wal_exists: bool
    wal_size_bytes: int
    shm_exists: bool
    journal_exists: bool
    tables: list[SqliteTableInfo]
    wal_header: WalHeaderInfo | None = None


def parse_wal_header(wal_path: Path) -> WalHeaderInfo | None:
    """Parse the 32-byte SQLite WAL header in read-only mode if the file has a header."""
    resolved_wal = wal_path.expanduser().resolve()
    if not resolved_wal.is_file():
        return None

    size_bytes = resolved_wal.stat().st_size
    if size_bytes < 32:
        return None

    with resolved_wal.open("rb") as handle:
        header = handle.read(32)

    if len(header) < 32:
        return None

    magic, format_version, page_size, checkpoint_seq = struct.unpack(">IIII", header[:16])
    frame_payload_size = page_size + 24 if page_size > 0 else 0
    estimated_frames = (
        (size_bytes - 32) // frame_payload_size
        if frame_payload_size > 0 and size_bytes >= 32
        else 0
    )

    return WalHeaderInfo(
        magic_hex=f"0x{magic:08x}",
        format_version=int(format_version),
        page_size=int(page_size),
        checkpoint_seq=int(checkpoint_seq),
        estimated_frames=int(estimated_frames),
    )


def inspect_sqlite_db(db_path: Path) -> SqliteInspectionReport:
    """Open a SQLite database read-only to list user tables, columns, row counts, and WAL info."""
    resolved_db = db_path.expanduser().resolve()
    if not resolved_db.is_file():
        raise FileNotFoundError(f"SQLite database does not exist: {resolved_db}")

    size_bytes = resolved_db.stat().st_size
    wal_path = Path(f"{resolved_db}-wal")
    shm_path = Path(f"{resolved_db}-shm")
    journal_path = Path(f"{resolved_db}-journal")

    wal_exists = wal_path.is_file()
    wal_size_bytes = wal_path.stat().st_size if wal_exists else 0
    shm_exists = shm_path.is_file()
    journal_exists = journal_path.is_file()
    wal_header = parse_wal_header(wal_path) if wal_exists else None

    uri = f"{resolved_db.as_uri()}?mode=ro"
    tables: list[SqliteTableInfo] = []

    with sqlite3.connect(uri, uri=True) as conn:
        table_rows = conn.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
            ORDER BY name ASC
            """
        ).fetchall()

        for (table_name,) in table_rows:
            name_str = str(table_name)
            quoted_name = '"' + name_str.replace('"', '""') + '"'
            col_rows = conn.execute(f"PRAGMA table_info({quoted_name})").fetchall()
            columns = [str(col[1]) for col in col_rows]
            count_row = conn.execute(f"SELECT COUNT(*) FROM {quoted_name}").fetchone()
            row_count = int(count_row[0]) if count_row is not None else 0

            tables.append(
                SqliteTableInfo(
                    name=name_str,
                    row_count=row_count,
                    columns=columns,
                )
            )

    return SqliteInspectionReport(
        db_path=str(resolved_db),
        size_bytes=size_bytes,
        wal_exists=wal_exists,
        wal_size_bytes=wal_size_bytes,
        shm_exists=shm_exists,
        journal_exists=journal_exists,
        tables=tables,
        wal_header=wal_header,
    )