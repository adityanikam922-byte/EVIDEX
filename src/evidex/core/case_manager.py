"""Case management module for creating and tracking EVIDEX investigations."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

CASE_SUBFOLDERS: tuple[str, ...] = (
    "Case_Information",
    "Device_Information",
    "Original_Acquisition",
    "Recovered_Data",
    "Metadata",
    "Database_Analysis",
    "Browser_Artifacts",
    "Search_Results",
    "Timeline",
    "Hashes",
    "Logs",
    "Reports",
)


@dataclass(frozen=True)
class CaseRecord:
    """Represents a created investigation case."""

    case_id: str
    title: str
    investigator: str
    created_at: str
    case_dir: Path
    db_path: Path


@dataclass(frozen=True)
class CaseSummary:
    """Summary metadata and artifact counts for an existing case."""

    case_id: str
    title: str
    investigator: str
    created_at: str
    notes: str
    case_dir: Path
    original_files_count: int
    recovered_files_count: int


def _next_case_id(cases_root: Path) -> str:
    """Generate the next sequential CASE_XXXX identifier."""
    existing_numbers: list[int] = []
    if cases_root.exists():
        for entry in cases_root.iterdir():
            if entry.is_dir() and entry.name.startswith("CASE_"):
                suffix = entry.name.removeprefix("CASE_")
                if suffix.isdigit():
                    existing_numbers.append(int(suffix))
    next_num = max(existing_numbers, default=0) + 1
    return f"CASE_{next_num:04d}"


def _init_case_db(db_path: Path, record: CaseRecord, notes: str = "") -> None:
    """Create the per-case SQLite database and insert initial case metadata."""
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_info (
                case_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                investigator TEXT NOT NULL,
                created_at TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.execute(
            """
            INSERT INTO case_info (case_id, title, investigator, created_at, notes)
            VALUES (?, ?, ?, ?, ?)
            """,
            (record.case_id, record.title, record.investigator, record.created_at, notes),
        )
        conn.commit()


def create_case(
    title: str,
    investigator: str,
    base_dir: Path | None = None,
    notes: str = "",
) -> CaseRecord:
    """Create a new EVIDEX case directory tree and initialize its SQLite database."""
    project_root = base_dir if base_dir is not None else Path.cwd()
    cases_root = project_root / "Cases"
    cases_root.mkdir(parents=True, exist_ok=True)

    case_id = _next_case_id(cases_root)
    case_dir = cases_root / case_id
    for folder in CASE_SUBFOLDERS:
        (case_dir / folder).mkdir(parents=True, exist_ok=True)

    created_at = datetime.now(UTC).isoformat()
    db_path = case_dir / "Case_Information" / "case.db"

    record = CaseRecord(
        case_id=case_id,
        title=title.strip(),
        investigator=investigator.strip(),
        created_at=created_at,
        case_dir=case_dir,
        db_path=db_path,
    )
    _init_case_db(db_path, record, notes=notes.strip())
    return record


def _count_files(folder: Path) -> int:
    """Count regular files recursively inside a directory."""
    if not folder.is_dir():
        return 0
    return sum(1 for item in folder.rglob("*") if item.is_file())


def get_case_summary(case_dir: Path) -> CaseSummary:
    """Load case metadata and artifact counts for a case directory."""
    resolved = case_dir.expanduser().resolve()
    db_path = resolved / "Case_Information" / "case.db"
    if not resolved.is_dir() or not db_path.is_file():
        raise FileNotFoundError(f"Valid case workspace not found at: {resolved}")

    uri = f"{db_path.as_uri()}?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        row = conn.execute(
            "SELECT case_id, title, investigator, created_at, notes FROM case_info LIMIT 1"
        ).fetchone()

    if row is None:
        raise ValueError(f"case_info table is empty in: {db_path}")

    return CaseSummary(
        case_id=str(row[0]),
        title=str(row[1]),
        investigator=str(row[2]),
        created_at=str(row[3]),
        notes=str(row[4]),
        case_dir=resolved,
        original_files_count=_count_files(resolved / "Original_Acquisition"),
        recovered_files_count=_count_files(resolved / "Recovered_Data"),
    )


def list_cases(base_dir: Path | None = None) -> list[CaseSummary]:
    """List summaries for all valid CASE_* directories under base_dir/Cases."""
    project_root = base_dir if base_dir is not None else Path.cwd()
    cases_root = project_root / "Cases"
    if not cases_root.is_dir():
        return []

    summaries: list[CaseSummary] = []
    for entry in sorted(cases_root.iterdir()):
        if entry.is_dir() and entry.name.startswith("CASE_"):
            db_path = entry / "Case_Information" / "case.db"
            if db_path.is_file():
                summaries.append(get_case_summary(entry))
    return summaries