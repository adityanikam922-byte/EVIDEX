"""Command-line interface entry point for EVIDEX."""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from evidex import __version__
from evidex.core.carver import carve_file_signatures
from evidex.core.case_manager import create_case, get_case_summary, list_cases
from evidex.core.integrity import (
    compute_sha256,
    list_custody_events,
    record_custody_event,
    verify_sha256,
)
from evidex.core.reporter import generate_case_report
from evidex.core.search_engine import search_directory_text
from evidex.core.signatures import inspect_file
from evidex.core.sqlite_forensics import inspect_sqlite_db
from evidex.core.timeline import build_case_timeline

app = typer.Typer(
    name="evidex",
    help="EVIDEX — Universal Digital Forensics and Data Recovery Workstation",
    no_args_is_help=True,
)
case_app = typer.Typer(
    name="case",
    help="Manage EVIDEX investigation cases",
    no_args_is_help=True,
)
hash_app = typer.Typer(
    name="hash",
    help="Compute and verify file cryptographic hashes",
    no_args_is_help=True,
)
custody_app = typer.Typer(
    name="custody",
    help="Inspect chain-of-custody records for a case",
    no_args_is_help=True,
)
inspect_app = typer.Typer(
    name="inspect",
    help="Inspect file magic bytes, metadata, and extension mismatches",
    no_args_is_help=True,
)
sqlite_app = typer.Typer(
    name="sqlite",
    help="Inspect SQLite databases and WAL/journal artifacts",
    no_args_is_help=True,
)
search_app = typer.Typer(
    name="search",
    help="Search across text and forensic artifact files",
    no_args_is_help=True,
)
timeline_app = typer.Typer(
    name="timeline",
    help="Build and view chronological case timelines",
    no_args_is_help=True,
)
report_app = typer.Typer(
    name="report",
    help="Generate forensic case reports",
    no_args_is_help=True,
)
carve_app = typer.Typer(
    name="carve",
    help="Carve embedded files from raw binaries or disk images",
    no_args_is_help=True,
)
app.add_typer(case_app, name="case")
app.add_typer(hash_app, name="hash")
app.add_typer(custody_app, name="custody")
app.add_typer(inspect_app, name="inspect")
app.add_typer(sqlite_app, name="sqlite")
app.add_typer(search_app, name="search")
app.add_typer(timeline_app, name="timeline")
app.add_typer(report_app, name="report")
app.add_typer(carve_app, name="carve")
console = Console()


@app.command()
def version() -> None:
    """Display the installed EVIDEX version."""
    console.print(f"[bold cyan]EVIDEX[/bold cyan] v{__version__}")


@app.command()
def gui(
    base_dir: Annotated[
        Path | None,
        typer.Option("--base-dir", help="Project root containing Cases/ (defaults to current dir)"),
    ] = None,
) -> None:
    """Launch the PySide6 desktop GUI workstation."""
    from evidex.gui.main_window import launch_gui

    exit_code = launch_gui(base_dir=base_dir)
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


@case_app.command("create")
def case_create(
    title: Annotated[str, typer.Option("--title", "-t", help="Short title for the investigation")],
    investigator: Annotated[
        str, typer.Option("--investigator", "-i", help="Name or ID of the investigator")
    ],
    notes: Annotated[
        str, typer.Option("--notes", "-n", help="Optional initial notes for the case")
    ] = "",
) -> None:
    """Create a new EVIDEX case workspace and SQLite database."""
    record = create_case(title=title, investigator=investigator, notes=notes)
    console.print(f"[bold green]Created {record.case_id}[/bold green]: {record.title}")
    console.print(f"Investigator: {record.investigator}")
    console.print(f"Case Folder: {record.case_dir}")
    console.print(f"Case DB: {record.db_path}")


@case_app.command("list")
def case_list(
    base_dir: Annotated[
        Path | None,
        typer.Option("--base-dir", help="Project root containing Cases/ (defaults to current dir)"),
    ] = None,
) -> None:
    """List existing EVIDEX investigation cases."""
    cases = list_cases(base_dir=base_dir)
    table = Table(title=f"EVIDEX Cases ({len(cases)})")
    table.add_column("Case ID", style="cyan")
    table.add_column("Title", style="green")
    table.add_column("Investigator")
    table.add_column("Original Files", justify="right")
    table.add_column("Recovered Files", justify="right")
    table.add_column("Created (UTC)", style="dim")

    for item in cases:
        table.add_row(
            item.case_id,
            item.title,
            item.investigator,
            str(item.original_files_count),
            str(item.recovered_files_count),
            item.created_at,
        )

    console.print(table)


@case_app.command("show")
def case_show(
    case_id: Annotated[str, typer.Option("--case-id", "-c", help="Case ID (e.g., CASE_0001)")],
    base_dir: Annotated[
        Path | None,
        typer.Option("--base-dir", help="Project root containing Cases/ (defaults to current dir)"),
    ] = None,
) -> None:
    """Display details and artifact counts for a single case."""
    project_root = base_dir if base_dir is not None else Path.cwd()
    case_dir = project_root / "Cases" / case_id.strip()
    try:
        summary = get_case_summary(case_dir)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[bold cyan]Case ID:[/bold cyan] {summary.case_id}")
    console.print(f"Title: {summary.title}")
    console.print(f"Investigator: {summary.investigator}")
    console.print(f"Created (UTC): {summary.created_at}")
    console.print(f"Case Folder: {summary.case_dir}")
    console.print(f"Original Acquisition Files: {summary.original_files_count}")
    console.print(f"Recovered Data Files: {summary.recovered_files_count}")
    console.print(f"Notes: {summary.notes or 'None'}")


@hash_app.command("file")
def hash_file(
    file_path: Annotated[Path, typer.Argument(help="Path to the target file to hash")],
    case_id: Annotated[
        str | None,
        typer.Option("--case-id", "-c", help="Optional Case ID (e.g., CASE_0001) to log custody"),
    ] = None,
    investigator: Annotated[
        str,
        typer.Option("--investigator", "-i", help="Investigator name when logging custody"),
    ] = "Investigator",
    base_dir: Annotated[
        Path | None,
        typer.Option("--base-dir", help="Project root containing Cases/ (defaults to current dir)"),
    ] = None,
) -> None:
    """Compute the SHA-256 hash of a file and optionally log to chain of custody."""
    resolved_path = file_path.expanduser().resolve()
    try:
        digest = compute_sha256(resolved_path)
    except FileNotFoundError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[bold cyan]SHA-256:[/bold cyan] {digest}")
    console.print(f"File: {resolved_path}")

    if case_id:
        project_root = base_dir if base_dir is not None else Path.cwd()
        db_path = project_root / "Cases" / case_id.strip() / "Case_Information" / "case.db"
        if not db_path.is_file():
            console.print(f"[bold red]Error:[/bold red] Case database not found: {db_path}")
            raise typer.Exit(code=1)
        entry = record_custody_event(
            db_path=db_path,
            case_id=case_id,
            investigator=investigator,
            action="SHA256_HASH",
            target_path=str(resolved_path),
            sha256=digest,
            details="Computed SHA-256 hash via CLI",
        )
        console.print(
            f"[bold green]Logged custody entry #{entry.entry_id}[/bold green] for {entry.case_id}"
        )


@hash_app.command("verify")
def hash_verify(
    file_path: Annotated[Path, typer.Argument(help="Path to the target file to verify")],
    expected: Annotated[
        str, typer.Option("--expected", "-e", help="Expected SHA-256 hex digest")
    ],
    case_id: Annotated[
        str | None,
        typer.Option("--case-id", "-c", help="Optional Case ID (e.g., CASE_0001) to log custody"),
    ] = None,
    investigator: Annotated[
        str,
        typer.Option("--investigator", "-i", help="Investigator name when logging custody"),
    ] = "Investigator",
    base_dir: Annotated[
        Path | None,
        typer.Option("--base-dir", help="Project root containing Cases/ (defaults to current dir)"),
    ] = None,
) -> None:
    """Verify a file's SHA-256 digest against an expected hash."""
    resolved_path = file_path.expanduser().resolve()
    db_path: Path | None = None
    if case_id:
        project_root = base_dir if base_dir is not None else Path.cwd()
        candidate_db = project_root / "Cases" / case_id.strip() / "Case_Information" / "case.db"
        if not candidate_db.is_file():
            console.print(f"[bold red]Error:[/bold red] Case database not found: {candidate_db}")
            raise typer.Exit(code=1)
        db_path = candidate_db

    try:
        result = verify_sha256(
            file_path=resolved_path,
            expected_sha256=expected,
            case_id=case_id.strip() if case_id else None,
            db_path=db_path,
            investigator=investigator,
        )
    except FileNotFoundError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    status_label = (
        "[bold green]MATCHED[/bold green]"
        if result.matched
        else "[bold red]MISMATCH[/bold red]"
    )
    console.print(f"[bold cyan]Status:[/bold cyan] {status_label}")
    console.print(f"File: {result.file_path}")
    console.print(f"Expected SHA-256: {result.expected_sha256}")
    console.print(f"Actual SHA-256:   {result.actual_sha256}")

    if case_id:
        action_logged = "HASH_VERIFIED" if result.matched else "HASH_MISMATCH"
        console.print(f"Logged custody action: {action_logged} for {case_id.strip()}")


@custody_app.command("list")
def custody_list(
    case_id: Annotated[str, typer.Option("--case-id", "-c", help="Case ID (e.g., CASE_0001)")],
    base_dir: Annotated[
        Path | None,
        typer.Option("--base-dir", help="Project root containing Cases/ (defaults to current dir)"),
    ] = None,
) -> None:
    """List chain-of-custody entries for a case."""
    project_root = base_dir if base_dir is not None else Path.cwd()
    db_path = project_root / "Cases" / case_id.strip() / "Case_Information" / "case.db"
    if not db_path.is_file():
        console.print(f"[bold red]Error:[/bold red] Case database not found: {db_path}")
        raise typer.Exit(code=1)

    events = list_custody_events(db_path)
    table = Table(title=f"Chain of Custody — {case_id.strip()}")
    table.add_column("ID", justify="right", style="cyan")
    table.add_column("Timestamp (UTC)", style="dim")
    table.add_column("Investigator")
    table.add_column("Action", style="green")
    table.add_column("Target Path")
    table.add_column("SHA-256")

    for ev in events:
        table.add_row(
            str(ev.entry_id),
            ev.timestamp,
            ev.investigator,
            ev.action,
            ev.target_path,
            ev.sha256[:16] + "..." if len(ev.sha256) > 16 else ev.sha256,
        )

    console.print(table)


@inspect_app.command("file")
def inspect_file_cmd(
    file_path: Annotated[Path, typer.Argument(help="Path to the file to inspect")],
) -> None:
    """Inspect magic-byte signature, file metadata, and extension mismatch status."""
    try:
        report = inspect_file(file_path)
    except FileNotFoundError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    mismatch_text = (
        "[bold red]YES (Extension Mismatch)[/bold red]"
        if report.extension_mismatch
        else "[bold green]No[/bold green]"
    )
    console.print(f"[bold cyan]File:[/bold cyan] {report.path}")
    console.print(f"Detected Type: {report.detected_type} ({report.mime_type})")
    console.print(f"Declared Extension: {report.declared_extension}")
    console.print(f"Size: {report.size_bytes} bytes")
    console.print(f"Modified (UTC): {report.modified_utc}")
    console.print(f"Extension Mismatch: {mismatch_text}")


@sqlite_app.command("inspect")
def sqlite_inspect_cmd(
    db_path: Annotated[Path, typer.Argument(help="Path to the SQLite database file")],
) -> None:
    """Inspect SQLite tables, row counts, and companion WAL/journal files."""
    try:
        report = inspect_sqlite_db(db_path)
    except FileNotFoundError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[bold cyan]SQLite DB:[/bold cyan] {report.db_path} ({report.size_bytes} bytes)")
    console.print(
        f"WAL: {'Yes' if report.wal_exists else 'No'} ({report.wal_size_bytes} bytes) | "
        f"SHM: {'Yes' if report.shm_exists else 'No'} | "
        f"Journal: {'Yes' if report.journal_exists else 'No'}"
    )
    if report.wal_header is not None:
        console.print(
            f"WAL Header: magic={report.wal_header.magic_hex}, "
            f"version={report.wal_header.format_version}, "
            f"page_size={report.wal_header.page_size}, "
            f"checkpoint_seq={report.wal_header.checkpoint_seq}, "
            f"est_frames={report.wal_header.estimated_frames}"
        )

    table = Table(title="Tables")
    table.add_column("Table Name", style="cyan")
    table.add_column("Rows", justify="right", style="green")
    table.add_column("Columns")

    for tbl in report.tables:
        table.add_row(tbl.name, str(tbl.row_count), ", ".join(tbl.columns))

    console.print(table)


@search_app.command("text")
def search_text_cmd(
    query: Annotated[str, typer.Argument(help="Search keyword or phrase")],
    target_dir: Annotated[
        Path,
        typer.Option("--dir", "-d", help="Directory to search (defaults to current dir)"),
    ] = Path("."),
    case_sensitive: Annotated[
        bool,
        typer.Option("--case-sensitive", help="Match case exactly"),
    ] = False,
) -> None:
    """Search text/log files under a directory for matching lines."""
    try:
        hits = search_directory_text(target_dir, query=query, case_sensitive=case_sensitive)
    except FileNotFoundError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"Search Results for '{query}' ({len(hits)} hits)")
    table.add_column("File", style="cyan")
    table.add_column("Line", justify="right", style="green")
    table.add_column("Snippet")

    for hit in hits[:50]:
        table.add_row(hit.file_path, str(hit.line_number), hit.snippet)

    console.print(table)


@timeline_app.command("show")
def timeline_show_cmd(
    case_id: Annotated[str, typer.Option("--case-id", "-c", help="Case ID (e.g., CASE_0001)")],
    base_dir: Annotated[
        Path | None,
        typer.Option("--base-dir", help="Project root containing Cases/ (defaults to current dir)"),
    ] = None,
) -> None:
    """Display chronological timeline events for a case."""
    project_root = base_dir if base_dir is not None else Path.cwd()
    case_dir = project_root / "Cases" / case_id.strip()
    try:
        events = build_case_timeline(case_dir)
    except FileNotFoundError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"Timeline — {case_id.strip()} ({len(events)} events)")
    table.add_column("Timestamp (UTC)", style="dim")
    table.add_column("Source", style="cyan")
    table.add_column("Event", style="green")
    table.add_column("Target")
    table.add_column("Details")

    for ev in events[:50]:
        table.add_row(ev.timestamp_utc, ev.source, ev.event_type, ev.target, ev.details)

    console.print(table)


@report_app.command("generate")
def report_generate_cmd(
    case_id: Annotated[str, typer.Option("--case-id", "-c", help="Case ID (e.g., CASE_0001)")],
    investigator: Annotated[
        str | None,
        typer.Option("--investigator", "-i", help="Override investigator name in report"),
    ] = None,
    base_dir: Annotated[
        Path | None,
        typer.Option("--base-dir", help="Project root containing Cases/ (defaults to current dir)"),
    ] = None,
) -> None:
    """Generate a Markdown report in Cases/<CASE_ID>/Reports/."""
    project_root = base_dir if base_dir is not None else Path.cwd()
    case_dir = project_root / "Cases" / case_id.strip()
    try:
        report_path = generate_case_report(case_dir, investigator=investigator, log_custody=True)
    except FileNotFoundError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[bold green]Report generated:[/bold green] {report_path}")


@carve_app.command("scan")
def carve_scan_cmd(
    source_file: Annotated[Path, typer.Argument(help="Path to binary or disk image to carve")],
    case_id: Annotated[str, typer.Option("--case-id", "-c", help="Case ID (e.g., CASE_0001)")],
    investigator: Annotated[
        str,
        typer.Option("--investigator", "-i", help="Investigator name for custody log"),
    ] = "Investigator",
    base_dir: Annotated[
        Path | None,
        typer.Option("--base-dir", help="Project root containing Cases/ (defaults to current dir)"),
    ] = None,
) -> None:
    """Carve known file signatures into Cases/<CASE_ID>/Recovered_Data/."""
    project_root = base_dir if base_dir is not None else Path.cwd()
    case_dir = project_root / "Cases" / case_id.strip()
    try:
        artifacts = carve_file_signatures(
            source_path=source_file,
            case_dir=case_dir,
            investigator=investigator,
            log_custody=True,
        )
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"Carved Artifacts ({len(artifacts)})")
    table.add_column("Type", style="cyan")
    table.add_column("Offsets", style="green")
    table.add_column("Size", justify="right")
    table.add_column("Output Path")
    table.add_column("SHA-256")

    for art in artifacts:
        table.add_row(
            art.file_type,
            f"{art.start_offset}..{art.end_offset}",
            f"{art.size_bytes} B",
            art.output_path,
            art.sha256[:16] + "...",
        )

    console.print(table)


if __name__ == "__main__":
    app()