# EVIDEX — Digital Forensics & Data Recovery Workstation

## Project Overview

**EVIDEX** is a local-first, modular, cross-platform digital forensics and data recovery workstation built in Python.

Designed around strict evidence integrity and read-only analysis boundaries, EVIDEX provides both a **Typer + Rich CLI** and an integrated **PySide6 Desktop Workstation** for managing forensic cases, verifying SHA-256 hashes, maintaining an immutable chain-of-custody audit ledger, inspecting file signatures and SQLite/WAL databases, carving embedded artifacts, searching evidence directories, building chronological UTC timelines, and generating Markdown forensic reports.

---

## Key Features

- **Structured Case Management (`CASE_XXXX`):** Automatically scaffolds isolated directories for `Original_Evidence/`, `Recovered_Data/`, `Reports/`, and `Case_Information/case.db`.
- **SHA-256 Hashing & Integrity Verification:** Computes cryptographic SHA-256 digests and verifies files against expected reference hashes.
- **Immutable Chain-of-Custody Ledger:** Records every acquisition, hash verification, signature carve, and report generation event in a schema-adaptive SQLite audit table.
- **Magic-Byte File Signature Inspection:** Identifies 11 binary file headers and flags disguised or mismatched file extensions.
- **Read-Only SQLite & WAL Forensics:** Inspects SQLite 3 schemas and row counts (`mode=ro`) alongside `-wal`, `-shm`, and `-journal` companion files, parsing 32-byte WAL headers and estimated frame counts.
- **Multi-Format Signature File Carving:** Extracts embedded **PNG**, **JPEG**, **PDF**, **ZIP** (including 22-byte EOCD headers and comment lengths), and **SQLite 3** databases (parsing page size and page count) into `Recovered_Data/` with SHA-256 digests.
- **Recursive Forensic Text Search:** Scans case folders and log files with line-number and context snippets.
- **Unified Chronological Timeline Builder:** Merges chain-of-custody database entries and filesystem timestamps into a sorted UTC event timeline.
- **Automated Markdown Case Reporting:** Compiles case metadata, evidence counts, custody logs, and timeline summaries into structured `.md` reports.
- **4-Tab PySide6 Desktop Workstation:**
  - **Cases & Custody:** Create cases, inspect summaries, and refresh live chain-of-custody logs.
  - **Hash & Integrity:** Compute and verify SHA-256 hashes with automatic custody logging.
  - **Inspector & SQLite:** Analyze file signatures and inspect SQLite/WAL tables.
  - **Carve, Search & Report:** Run signature carving, one-click **Inspect Carved DB**, keyword search, `Timeline Events` table view, and inline Markdown report preview.

---

## Technologies Used

- **Language:** Python 3.11+
- **CLI & Terminal UI:** Typer, Rich
- **Desktop GUI:** PySide6 (Qt for Python)
- **Data Validation & Storage:** Pydantic, SQLite 3
- **Testing & Code Quality:** Pytest (with offscreen Qt testing), Ruff, Mypy

---

## Requirements

- Python 3.11 or newer
- `pip`
- Git

---

## Installation and Usage

### Linux / Kali Linux

Open Terminal and run:

```bash
git clone https://github.com/adityanikam922-byte/EVIDEX.git

cd EVIDEX

python3 -m venv .venv

source .venv/bin/activate

python3 -m pip install --upgrade pip

python3 -m pip install -e ".[dev]"
```

Launch the desktop GUI or inspect CLI commands:

```bash
evidex gui

evidex --help
```

### Windows

Open PowerShell and run:

```powershell
git clone https://github.com/adityanikam922-byte/EVIDEX.git

cd EVIDEX

python -m venv .venv

.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip

python -m pip install -e ".[dev]"
```

Launch the desktop GUI:

```powershell
evidex gui
```

### macOS

Open Terminal and run:

```bash
git clone https://github.com/adityanikam922-byte/EVIDEX.git

cd EVIDEX

python3 -m venv .venv

source .venv/bin/activate

python3 -m pip install --upgrade pip

python3 -m pip install -e ".[dev]"
```

Launch the desktop GUI:

```bash
evidex gui
```

---

## Using EVIDEX (End-to-End Workflow)

### Initialize a Forensic Case:

```bash
evidex init-case --title "USB Drive Triage" --investigator "Aditya"
```

### Compute & Verify Evidence SHA-256 Hash:

```bash
evidex hash path/to/evidence.dd --case-id CASE_0001 --investigator "Aditya"
```

### Inspect File Signatures & SQLite/WAL Databases:

```bash
evidex inspect-file path/to/suspect_file

evidex inspect-sqlite path/to/database.db
```

### Carve Embedded Artifacts (PNG, JPEG, PDF, ZIP, SQLite):

```bash
evidex carve path/to/evidence.dd --case-id CASE_0001 --investigator "Aditya"
```

### Search Artifacts, Build Timeline & Generate Report:

```bash
evidex search Cases/CASE_0001 "password"

evidex timeline CASE_0001

evidex report CASE_0001 --investigator "Aditya"
```

### Or Run Everything Visually in the Desktop Workstation:

```bash
evidex gui
```

---

## Verification & Quality Checks

```bash
ruff check src tests

python -m pytest

mypy src
```

---

## Disclaimer

This tool is intended for educational purposes, digital forensics coursework, and authorized incident response or recovery investigations only. Always maintain read-only copies of original evidence media.

---

## Author

**Aditya Nikam** (@adityanikam922-byte)