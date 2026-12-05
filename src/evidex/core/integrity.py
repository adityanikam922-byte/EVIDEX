"""Evidence integrity hashing and chain-of-custody logging for EVIDEX."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

HASH_CHUNK_SIZE = 1024 * 1024


@dataclass(frozen=True)
class CustodyEvent:
    """Represents a single chain-of-custody log entry."""

    entry_id: int
    case_id: str
    timestamp: str
    investigator: str
    action: str
    target_path: str
    sha256: str
    details: str


@dataclass(frozen=True)
class HashVerificationResult:
    """Result of comparing a file's SHA-256 digest against an expected hash."""

    file_path: str
    expected_sha256: str
    actual_sha256: str
    matched: bool


def compute_sha256(file_path: Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Compute the hex SHA-256 digest of a file using streaming chunks."""
    resolved = file_path.expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Target file does not exist: {resolved}")

    digest = hashlib.sha256()
    with resolved.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _table_columns(conn: sqlite3.Connection) -> list[str]:
    """Return ordered column names for chain_of_custody."""
    rows = conn.execute("PRAGMA table_info(chain_of_custody)").fetchall()
    return [str(row[1]) for row in rows]


def _pick_col(columns: list[str], candidates: tuple[str, ...]) -> str | None:
    """Return the first matching column name from candidates."""
    lower_map = {c.lower(): c for c in columns}
    for cand in candidates:
        if cand.lower() in lower_map:
            return lower_map[cand.lower()]
    return None


def ensure_custody_table(db_path: Path) -> None:
    """Create the chain_of_custody table in a case SQLite database if absent."""
    resolved_db = db_path.expanduser().resolve()
    if not resolved_db.is_file():
        raise FileNotFoundError(f"Case SQLite database not found: {resolved_db}")

    with sqlite3.connect(resolved_db) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS chain_of_custody (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                investigator TEXT NOT NULL,
                action TEXT NOT NULL,
                target_path TEXT NOT NULL,
                sha256 TEXT NOT NULL DEFAULT '',
                details TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.commit()


def record_custody_event(
    db_path: Path,
    case_id: str,
    investigator: str,
    action: str,
    target_path: str,
    sha256: str = "",
    details: str = "",
) -> CustodyEvent:
    """Insert an immutable-style chain-of-custody record into case.db."""
    ensure_custody_table(db_path)
    resolved_db = db_path.expanduser().resolve()
    timestamp = datetime.now(UTC).isoformat()
    clean_case = case_id.strip()
    clean_inv = investigator.strip()
    clean_action = action.strip()
    clean_hash = sha256.strip()
    clean_details = details.strip()

    with sqlite3.connect(resolved_db) as conn:
        cols = _table_columns(conn)
        ts_col = _pick_col(cols, ("timestamp_utc", "timestamp", "created_at"))
        target_col = _pick_col(cols, ("target_path", "artifact_path", "file_path", "path"))
        hash_col = _pick_col(cols, ("sha256", "hash_sha256", "file_hash", "digest"))
        details_col = _pick_col(cols, ("details", "notes", "description", "comment"))

        insert_cols: list[str] = []
        insert_vals: list[object] = []

        if "case_id" in cols:
            insert_cols.append("case_id")
            insert_vals.append(clean_case)
        if ts_col:
            insert_cols.append(ts_col)
            insert_vals.append(timestamp)
        if "investigator" in cols:
            insert_cols.append("investigator")
            insert_vals.append(clean_inv)
        if "action" in cols:
            insert_cols.append("action")
            insert_vals.append(clean_action)
        if target_col:
            insert_cols.append(target_col)
            insert_vals.append(target_path)
        if hash_col:
            insert_cols.append(hash_col)
            insert_vals.append(clean_hash)
        if details_col:
            insert_cols.append(details_col)
            insert_vals.append(clean_details)

        placeholders = ", ".join("?" for _ in insert_cols)
        col_sql = ", ".join(insert_cols)
        cursor = conn.execute(
            f"INSERT INTO chain_of_custody ({col_sql}) VALUES ({placeholders})",
            insert_vals,
        )
        conn.commit()
        row_id = int(cursor.lastrowid or 0)

    return CustodyEvent(
        entry_id=row_id,
        case_id=clean_case,
        timestamp=timestamp,
        investigator=clean_inv,
        action=clean_action,
        target_path=target_path,
        sha256=clean_hash,
        details=clean_details,
    )


def list_custody_events(db_path: Path) -> list[CustodyEvent]:
    """Return all chain-of-custody records ordered by entry ID ascending."""
    resolved_db = db_path.expanduser().resolve()
    if not resolved_db.is_file():
        raise FileNotFoundError(f"Case SQLite database not found: {resolved_db}")

    ensure_custody_table(resolved_db)
    uri = f"{resolved_db.as_uri()}?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        cols = _table_columns(conn)
        id_col = _pick_col(cols, ("id", "rowid")) or "rowid"
        case_col = _pick_col(cols, ("case_id",))
        ts_col = _pick_col(cols, ("timestamp_utc", "timestamp", "created_at"))
        inv_col = _pick_col(cols, ("investigator",))
        action_col = _pick_col(cols, ("action",))
        target_col = _pick_col(cols, ("target_path", "artifact_path", "file_path", "path"))
        hash_col = _pick_col(cols, ("sha256", "hash_sha256", "file_hash", "digest"))
        details_col = _pick_col(cols, ("details", "notes", "description", "comment"))

        select_exprs = [
            id_col,
            case_col or "''",
            ts_col or "''",
            inv_col or "''",
            action_col or "''",
            target_col or "''",
            hash_col or "''",
            details_col or "''",
        ]
        sql = f"SELECT {', '.join(select_exprs)} FROM chain_of_custody ORDER BY {id_col} ASC"
        rows = conn.execute(sql).fetchall()

    return [
        CustodyEvent(
            entry_id=int(r[0]),
            case_id=str(r[1] or ""),
            timestamp=str(r[2] or ""),
            investigator=str(r[3] or ""),
            action=str(r[4] or ""),
            target_path=str(r[5] or ""),
            sha256=str(r[6] or ""),
            details=str(r[7] or ""),
        )
        for r in rows
    ]


def verify_sha256(
    file_path: Path,
    expected_sha256: str,
    case_id: str | None = None,
    db_path: Path | None = None,
    investigator: str = "Investigator",
    chunk_size: int = HASH_CHUNK_SIZE,
) -> HashVerificationResult:
    """Verify a file's SHA-256 digest against an expected hash and optionally log custody."""
    resolved = file_path.expanduser().resolve()
    actual_digest = compute_sha256(resolved, chunk_size=chunk_size)
    normalized_expected = expected_sha256.strip().lower()
    matched = hmac.compare_digest(actual_digest.lower(), normalized_expected)

    if case_id and db_path is not None:
        action = "HASH_VERIFIED" if matched else "HASH_MISMATCH"
        status_note = (
            "SHA-256 matched expected digest"
            if matched
            else "SHA-256 MISMATCH against expected digest"
        )
        record_custody_event(
            db_path=db_path,
            case_id=case_id,
            investigator=investigator,
            action=action,
            target_path=str(resolved),
            sha256=actual_digest,
            details=status_note,
        )

    return HashVerificationResult(
        file_path=str(resolved),
        expected_sha256=normalized_expected,
        actual_sha256=actual_digest,
        matched=matched,
    )