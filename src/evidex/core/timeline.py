"""Chronological forensic timeline builder for EVIDEX cases."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from evidex.core.integrity import list_custody_events


@dataclass(frozen=True)
class TimelineEvent:
    """A single timestamped event in a case timeline."""

    timestamp_utc: str
    source: str
    event_type: str
    target: str
    details: str


def build_case_timeline(case_dir: Path, db_path: Path | None = None) -> list[TimelineEvent]:
    """Build a sorted timeline from file mtimes inside case_dir and custody logs."""
    resolved_case = case_dir.expanduser().resolve()
    if not resolved_case.exists():
        raise FileNotFoundError(f"Case directory not found: {resolved_case}")

    events: list[TimelineEvent] = []

    for path in sorted(resolved_case.rglob("*")):
        if not path.is_file():
            continue
        ts = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC).isoformat()
        events.append(
            TimelineEvent(
                timestamp_utc=ts,
                source="FILE_MTIME",
                event_type="MODIFIED",
                target=str(path),
                details=f"Size={path.stat().st_size} bytes",
            )
        )

    effective_db = db_path if db_path is not None else (resolved_case / "Case_Information" / "case.db")
    if effective_db.is_file():
        for entry in list_custody_events(effective_db):
            events.append(
                TimelineEvent(
                    timestamp_utc=entry.timestamp,
                    source="CHAIN_OF_CUSTODY",
                    event_type=entry.action,
                    target=entry.target_path,
                    details=f"By {entry.investigator} | {entry.details}".strip(" |"),
                )
            )

    events.sort(key=lambda item: item.timestamp_utc)
    return events