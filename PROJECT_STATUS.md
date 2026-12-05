# EVIDEX — Project Status

- **Repository:** `https://github.com/adityanikam922-byte/EVIDEX` (`main` branch)
- **Milestone:** v1.0 Workstation Baseline
- **Quality Gates:** `ruff`, `pytest`, and `mypy` passing across the codebase

## Completed Components
- **Case & Evidence Management (`src/evidex/core/case_manager.py`):** Creates structured `Cases/CASE_XXXX` workspaces separating original evidence, recovered artifacts, reports, and `Case_Information/case.db`.
- **Integrity & Chain of Custody (`src/evidex/core/integrity.py`):** Computes and verifies SHA-256 digests and appends schema-adaptive `chain_of_custody` audit entries.
- **Signatures & SQLite/WAL Forensics (`src/evidex/core/signatures.py`, `src/evidex/core/sqlite_forensics.py`):** Detects file signatures with extension mismatch checks and inspects SQLite 3 databases plus `-wal`, `-shm`, and `-journal` headers.
- **File Carver (`src/evidex/core/carver.py`):** Carves PNG, JPEG, PDF, ZIP (handling EOCD comment length), and SQLite 3 databases into `Recovered_Data/` with SHA-256 hashes and custody logging.
- **Search, Timeline & Reporting (`src/evidex/core/search_engine.py`, `src/evidex/core/timeline.py`, `src/evidex/core/reporter.py`):** Performs recursive text searches, builds unified UTC timelines, and generates Markdown case reports.
- **CLI & PySide6 GUI (`src/evidex/cli.py`, `src/evidex/gui/main_window.py`):** Provides `evidex` and `evidex gui` commands along with the 4-tab desktop workstation featuring active case syncing, **Refresh Custody**, a `Timeline Events` table, inline Markdown report preview, and **Inspect Carved DB**.