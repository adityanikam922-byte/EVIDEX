"""Markdown forensic case report generator for EVIDEX."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from evidex.core.integrity import list_custody_events, record_custody_event
from evidex.core.timeline import build_case_timeline


def _read_case_info(db_path: Path) -> dict[str, str]:
    """Read case_info metadata from case.db."""
    uri = f"{db_path.as_uri()}?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        row = conn.execute(
            "SELECT case_id, title, investigator, created_at, notes FROM case_info LIMIT 1"
        ).fetchone()
    if row is None:
        return {}
    return {
        "case_id": str(row[0]),
        "title": str(row[1]),
        "investigator": str(row[2]),
        "created_at": str(row[3]),
        "notes": str(row[4]),
    }


def generate_case_report(
    case_dir: Path,
    investigator: str | None = None,
    log_custody: bool = True,
) -> Path:
    """Generate a Markdown report in Reports/ and optionally log a custody entry."""
    resolved_case = case_dir.expanduser().resolve()
    db_path = resolved_case / "Case_Information" / "case.db"
    if not resolved_case.is_dir() or not db_path.is_file():
        raise FileNotFoundError(f"Valid case workspace not found at: {resolved_case}")

    info = _read_case_info(db_path)
    case_id = info.get("case_id", resolved_case.name)
    title = info.get("title", "Untitled Case")
    lead = investigator.strip() if investigator else info.get("investigator", "Investigator")
    created_at = info.get("created_at", "N/A")
    notes = info.get("notes", "")

    custody_rows = list_custody_events(db_path)
    timeline_rows = build_case_timeline(resolved_case, db_path=db_path)
    generated_utc = datetime.now(UTC).isoformat()

    reports_dir = resolved_case / "Reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    report_path = reports_dir / f"{case_id}_report.md"

    lines: list[str] = [
        f"# EVIDEX Forensic Case Report — {case_id}",
        "",
        "## Case Overview",
        f"- **Case ID:** {case_id}",
        f"- **Title:** {title}",
        f"- **Investigator:** {lead}",
        f"- **Created (UTC):** {created_at}",
        f"- **Report Generated (UTC):** {generated_utc}",
        f"- **Notes:** {notes or 'None'}",
        "",
        f"## Chain of Custody ({len(custody_rows)} entries)",
        "",
        "| ID | Timestamp (UTC) | Investigator | Action | Target | SHA-256 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]

    for ev in custody_rows:
        short_hash = f"`{ev.sha256[:16]}...`" if ev.sha256 else "-"
        lines.append(
            f"| {ev.entry_id} | {ev.timestamp} | {ev.investigator} | "
            f"{ev.action} | `{ev.target_path}` | {short_hash} |"
        )

    lines.extend(
        [
            "",
            f"## Timeline Summary ({len(timeline_rows)} events)",
            "",
            "| Timestamp (UTC) | Source | Event | Target | Details |",
            "| --- | --- | --- | --- | --- |",
        ]
    )

    for item in timeline_rows[:100]:
        lines.append(
            f"| {item.timestamp_utc} | {item.source} | {item.event_type} | "
            f"`{item.target}` | {item.details} |"
        )

    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    if log_custody:
        record_custody_event(
            db_path=db_path,
            case_id=case_id,
            investigator=lead,
            action="REPORT_GENERATED",
            target_path=str(report_path),
            sha256="",
            details="Generated Markdown case report",
        )

    return report_path