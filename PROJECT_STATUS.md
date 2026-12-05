# EVIDEX — Project Status

## Current Development Stage
- **Stage:** Phase 1 Complete — Moving to Phase 2 (Core Engine & Case Management)

## Completed Features
- Created base directory layout (`src/evidex/core`, `tests`, `config`, `docs`)
- Initialized Git repository
- Configured `pyproject.toml`, `.gitignore`, `src/evidex/__init__.py`, and `README.md`
- Created dedicated `.venv` inside `~/Projects/EVIDEX` and installed `evidex` in editable mode
- Implemented initial CLI entry point (`src/evidex/cli.py`) and verified `ruff check src tests`

## Features in Progress
- Phase 2: Core Engine & Case Management (`CASE_0001` folder structure, case SQLite DB, manifest)

## Pending Features
- Phase 3: Evidence Integrity (SHA-256 hashing, chain-of-custody ledger, read-only folder & RAW/DD acquisition)
- Phase 4: File Signatures, Metadata Extraction & SQLite/WAL Forensics
- Phase 5: Universal Forensic Search Engine (SQLite FTS5) & Timeline Builder
- Phase 6: File Recovery / Carving & Disk Images (E01 / filesystem support)
- Phase 7: Mobile (ADB Android, iOS Backups) & OS Artefact Modules (Windows, Linux, macOS)
- Phase 8: Automated HTML/PDF Reporting & PySide6 GUI
- Phase 9: Validation, Synthetic Test Suite & Release Packaging

## Project Structure
- `pyproject.toml`, `README.md`, `PROJECT_STATUS.md`, `.gitignore`
- `src/evidex/__init__.py`, `src/evidex/cli.py`, `src/evidex/core/`
- `tests/`, `config/`, `docs/`

## Dependencies
- Installed in `.venv`: `typer`, `rich`, `pydantic`, `PyYAML`, `pytest`, `ruff`, `mypy`

## Test Results
- `ruff check src tests`: passed (`All checks passed!`)
- Unit tests: not written yet

## Known Limitations
- Only `evidex version` exists in the CLI so far; case management and forensic engines are not built yet.

## Next Development Step
- Design and create the Case Management module (`src/evidex/core/case_manager.py`) and wire `evidex case create` into `src/evidex/cli.py`.