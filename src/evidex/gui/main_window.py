"""PySide6 main window for EVIDEX forensic workstation."""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from evidex import __version__
from evidex.core.carver import CarvedArtifact, carve_file_signatures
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


def _populate_table(table: QTableWidget, headers: list[str], rows: list[list[str]]) -> None:
    """Populate a QTableWidget cleanly with read-only text cells."""
    table.clear()
    table.setColumnCount(len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setRowCount(len(rows))
    for r_idx, row in enumerate(rows):
        for c_idx, value in enumerate(row):
            item = QTableWidgetItem(value)
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            table.setItem(r_idx, c_idx, item)
    table.resizeColumnsToContents()


class EvidexMainWindow(QMainWindow):
    """Main desktop workstation window delegating directly to evidex.core modules."""

    def __init__(self, base_dir: Path | None = None) -> None:
        super().__init__()
        self.base_dir = (base_dir or Path.cwd()).expanduser().resolve()
        self._last_carved_artifacts: list[CarvedArtifact] = []
        self.setWindowTitle(f"EVIDEX Workstation v{__version__}")
        self.resize(1120, 760)

        root = QWidget()
        self.setCentralWidget(root)
        main_layout = QVBoxLayout(root)

        # Top workspace selector bar
        top_bar = QHBoxLayout()
        top_bar.addWidget(QLabel("Project Workspace:"))
        self.workspace_input = QLineEdit(str(self.base_dir))
        self.workspace_browse_btn = QPushButton("Browse...")
        self.refresh_cases_btn = QPushButton("Refresh Cases")
        top_bar.addWidget(self.workspace_input, stretch=1)
        top_bar.addWidget(self.workspace_browse_btn)
        top_bar.addWidget(self.refresh_cases_btn)
        main_layout.addLayout(top_bar)

        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs, stretch=1)

        self._build_cases_tab()
        self._build_hash_tab()
        self._build_inspector_tab()
        self._build_workflow_tab()

        self.workspace_browse_btn.clicked.connect(self._browse_workspace)
        self.refresh_cases_btn.clicked.connect(self.refresh_cases)
        self.refresh_cases()

    def _project_root(self) -> Path:
        raw = self.workspace_input.text().strip()
        return Path(raw).expanduser().resolve() if raw else self.base_dir

    def _case_dir(self, case_id: str) -> Path:
        return self._project_root() / "Cases" / case_id.strip()

    def _case_db(self, case_id: str) -> Path:
        return self._case_dir(case_id) / "Case_Information" / "case.db"

    def _show_error(self, title: str, message: str) -> None:
        QMessageBox.critical(self, title, message)

    def _browse_workspace(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self, "Select EVIDEX Project Root", str(self._project_root())
        )
        if chosen:
            self.workspace_input.setText(chosen)
            self.refresh_cases()

    # ------------------------------------------------------------------
    # Tab 1: Cases & Chain of Custody
    # ------------------------------------------------------------------
    def _build_cases_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        create_group = QGroupBox("Create New Case")
        form = QFormLayout(create_group)
        self.case_title_input = QLineEdit()
        self.case_title_input.setPlaceholderText("e.g., Disk Acquisition & Triage")
        self.case_investigator_input = QLineEdit("Aditya")
        self.case_notes_input = QLineEdit()
        self.create_case_btn = QPushButton("Create Case")
        form.addRow("Title:", self.case_title_input)
        form.addRow("Investigator:", self.case_investigator_input)
        form.addRow("Notes:", self.case_notes_input)
        form.addRow("", self.create_case_btn)
        layout.addWidget(create_group)

        self.cases_table = QTableWidget()
        layout.addWidget(QLabel("Existing Cases:"))
        layout.addWidget(self.cases_table, stretch=1)

        selector_row = QHBoxLayout()
        selector_row.addWidget(QLabel("Active Case:"))
        self.case_combo = QComboBox()
        self.load_custody_btn = QPushButton("Load Summary && Custody")
        self.refresh_custody_btn = QPushButton("Refresh Custody")
        selector_row.addWidget(self.case_combo, stretch=1)
        selector_row.addWidget(self.load_custody_btn)
        selector_row.addWidget(self.refresh_custody_btn)
        layout.addLayout(selector_row)

        self.case_summary_box = QTextEdit()
        self.case_summary_box.setReadOnly(True)
        self.case_summary_box.setMaximumHeight(110)
        layout.addWidget(self.case_summary_box)

        self.custody_table = QTableWidget()
        layout.addWidget(QLabel("Chain of Custody Log:"))
        layout.addWidget(self.custody_table, stretch=1)

        self.create_case_btn.clicked.connect(self._on_create_case)
        self.load_custody_btn.clicked.connect(self._on_load_custody)
        self.refresh_custody_btn.clicked.connect(self._on_load_custody)
        self.tabs.addTab(tab, "Cases && Custody")

    def refresh_cases(self) -> None:
        cases = list_cases(base_dir=self._project_root())
        rows = [
            [
                c.case_id,
                c.title,
                c.investigator,
                str(c.original_files_count),
                str(c.recovered_files_count),
                c.created_at,
            ]
            for c in cases
        ]
        _populate_table(
            self.cases_table,
            ["Case ID", "Title", "Investigator", "Original", "Recovered", "Created (UTC)"],
            rows,
        )

        current_id = self.case_combo.currentText()
        self.case_combo.clear()
        for c in cases:
            self.case_combo.addItem(c.case_id)
        if current_id:
            idx = self.case_combo.findText(current_id)
            if idx >= 0:
                self.case_combo.setCurrentIndex(idx)

    def _on_create_case(self) -> None:
        title = self.case_title_input.text().strip()
        investigator = self.case_investigator_input.text().strip() or "Investigator"
        notes = self.case_notes_input.text().strip()
        if not title:
            self._show_error("Validation Error", "Please enter a case title.")
            return

        record = create_case(
            title=title,
            investigator=investigator,
            notes=notes,
            base_dir=self._project_root(),
        )
        self.case_title_input.clear()
        self.case_notes_input.clear()
        self.refresh_cases()
        idx = self.case_combo.findText(record.case_id)
        if idx >= 0:
            self.case_combo.setCurrentIndex(idx)
        self._on_load_custody()

    def _on_load_custody(self) -> None:
        case_id = self.case_combo.currentText().strip()
        if not case_id:
            return
        try:
            summary = get_case_summary(self._case_dir(case_id))
            events = list_custody_events(self._case_db(case_id))
        except (FileNotFoundError, ValueError) as exc:
            self._show_error("Case Load Error", str(exc))
            return

        self.case_summary_box.setPlainText(
            f"Case: {summary.case_id} — {summary.title}\n"
            f"Investigator: {summary.investigator} | Created: {summary.created_at}\n"
            f"Folder: {summary.case_dir}\n"
            f"Original Files: {summary.original_files_count} | "
            f"Recovered Files: {summary.recovered_files_count}"
        )
        _populate_table(
            self.custody_table,
            ["ID", "Timestamp (UTC)", "Investigator", "Action", "Target", "SHA-256", "Details"],
            [
                [
                    str(e.entry_id),
                    e.timestamp,
                    e.investigator,
                    e.action,
                    e.target_path,
                    e.sha256,
                    e.details,
                ]
                for e in events
            ],
        )

    # ------------------------------------------------------------------
    # Tab 2: Hash & Integrity Verification
    # ------------------------------------------------------------------
    def _build_hash_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        form = QFormLayout()
        file_row = QHBoxLayout()
        self.hash_file_input = QLineEdit()
        self.hash_browse_btn = QPushButton("Browse File...")
        file_row.addWidget(self.hash_file_input, stretch=1)
        file_row.addWidget(self.hash_browse_btn)

        self.expected_hash_input = QLineEdit()
        self.expected_hash_input.setPlaceholderText("Optional expected SHA-256 hex digest for verify")
        self.hash_case_input = QLineEdit()
        self.hash_case_input.setPlaceholderText("Optional Case ID (e.g., CASE_0001) to log custody")
        self.log_custody_chk = QCheckBox("Record action to case chain of custody")
        self.log_custody_chk.setChecked(True)

        form.addRow("Target File:", file_row)
        form.addRow("Expected SHA-256:", self.expected_hash_input)
        form.addRow("Case ID:", self.hash_case_input)
        form.addRow("", self.log_custody_chk)
        layout.addLayout(form)

        btn_row = QHBoxLayout()
        self.compute_hash_btn = QPushButton("Compute SHA-256")
        self.verify_hash_btn = QPushButton("Verify Expected SHA-256")
        btn_row.addWidget(self.compute_hash_btn)
        btn_row.addWidget(self.verify_hash_btn)
        layout.addLayout(btn_row)

        self.hash_output_box = QTextEdit()
        self.hash_output_box.setReadOnly(True)
        layout.addWidget(self.hash_output_box, stretch=1)

        self.hash_browse_btn.clicked.connect(self._browse_hash_file)
        self.compute_hash_btn.clicked.connect(self._on_compute_hash)
        self.verify_hash_btn.clicked.connect(self._on_verify_hash)
        self.tabs.addTab(tab, "Hash && Integrity")

    def _browse_hash_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Evidence File")
        if path:
            self.hash_file_input.setText(path)

    def _on_compute_hash(self) -> None:
        raw_path = self.hash_file_input.text().strip()
        if not raw_path:
            self._show_error("Missing File", "Select a target file first.")
            return
        try:
            target = Path(raw_path).expanduser().resolve()
            digest = compute_sha256(target)
            case_id = self.hash_case_input.text().strip()
            logged_msg = ""
            if case_id and self.log_custody_chk.isChecked():
                ev = record_custody_event(
                    db_path=self._case_db(case_id),
                    case_id=case_id,
                    investigator=self.case_investigator_input.text().strip() or "Investigator",
                    action="SHA256_HASH",
                    target_path=str(target),
                    sha256=digest,
                    details="Computed SHA-256 via GUI",
                )
                logged_msg = f"\nCustody Log: Entry #{ev.entry_id} ({ev.action}) recorded for {case_id}"
            self.hash_output_box.setPlainText(f"File: {target}\nSHA-256: {digest}{logged_msg}")
        except FileNotFoundError as exc:
            self._show_error("Hash Error", str(exc))

    def _on_verify_hash(self) -> None:
        raw_path = self.hash_file_input.text().strip()
        expected = self.expected_hash_input.text().strip()
        if not raw_path or not expected:
            self._show_error("Missing Input", "Provide both a target file and expected SHA-256.")
            return
        try:
            target = Path(raw_path).expanduser().resolve()
            case_id = self.hash_case_input.text().strip()
            db_path = (
                self._case_db(case_id)
                if (case_id and self.log_custody_chk.isChecked())
                else None
            )
            result = verify_sha256(
                file_path=target,
                expected_sha256=expected,
                case_id=case_id or None,
                db_path=db_path,
                investigator=self.case_investigator_input.text().strip() or "Investigator",
            )
            status = "MATCHED" if result.matched else "MISMATCH"
            self.hash_output_box.setPlainText(
                f"Status: {status}\n"
                f"File: {result.file_path}\n"
                f"Expected: {result.expected_sha256}\n"
                f"Actual:   {result.actual_sha256}"
            )
        except FileNotFoundError as exc:
            self._show_error("Verification Error", str(exc))

    # ------------------------------------------------------------------
    # Tab 3: File Signature & SQLite/WAL Inspector
    # ------------------------------------------------------------------
    def _build_inspector_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        form = QFormLayout()
        sig_row = QHBoxLayout()
        self.sig_file_input = QLineEdit()
        self.sig_browse_btn = QPushButton("Browse File...")
        self.inspect_sig_btn = QPushButton("Inspect Signature")
        sig_row.addWidget(self.sig_file_input, stretch=1)
        sig_row.addWidget(self.sig_browse_btn)
        sig_row.addWidget(self.inspect_sig_btn)

        db_row = QHBoxLayout()
        self.sqlite_file_input = QLineEdit()
        self.sqlite_browse_btn = QPushButton("Browse SQLite DB...")
        self.inspect_sqlite_btn = QPushButton("Inspect SQLite && WAL")
        db_row.addWidget(self.sqlite_file_input, stretch=1)
        db_row.addWidget(self.sqlite_browse_btn)
        db_row.addWidget(self.inspect_sqlite_btn)

        form.addRow("File Signature:", sig_row)
        form.addRow("SQLite Database:", db_row)
        layout.addLayout(form)

        self.inspector_summary_box = QTextEdit()
        self.inspector_summary_box.setReadOnly(True)
        self.inspector_summary_box.setMaximumHeight(130)
        layout.addWidget(self.inspector_summary_box)

        self.sqlite_tables_table = QTableWidget()
        layout.addWidget(QLabel("SQLite Tables:"))
        layout.addWidget(self.sqlite_tables_table, stretch=1)

        self.sig_browse_btn.clicked.connect(self._browse_sig_file)
        self.sqlite_browse_btn.clicked.connect(self._browse_sqlite_file)
        self.inspect_sig_btn.clicked.connect(self._on_inspect_signature)
        self.inspect_sqlite_btn.clicked.connect(self._on_inspect_sqlite)
        self.tabs.addTab(tab, "Inspector && SQLite")

    def _browse_sig_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select File to Inspect")
        if path:
            self.sig_file_input.setText(path)

    def _browse_sqlite_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select SQLite Database")
        if path:
            self.sqlite_file_input.setText(path)

    def _on_inspect_signature(self) -> None:
        raw = self.sig_file_input.text().strip()
        if not raw:
            self._show_error("Missing File", "Select a file to inspect.")
            return
        try:
            rep = inspect_file(Path(raw))
            self.inspector_summary_box.setPlainText(
                f"File: {rep.path}\n"
                f"Detected Type: {rep.detected_type} ({rep.mime_type})\n"
                f"Declared Extension: {rep.declared_extension} | "
                f"Extension Mismatch: {'YES' if rep.extension_mismatch else 'No'}\n"
                f"Size: {rep.size_bytes} bytes | Modified (UTC): {rep.modified_utc}"
            )
        except FileNotFoundError as exc:
            self._show_error("Signature Error", str(exc))

    def _on_inspect_sqlite(self) -> None:
        raw = self.sqlite_file_input.text().strip()
        if not raw:
            self._show_error("Missing Database", "Select a SQLite database file.")
            return
        try:
            rep = inspect_sqlite_db(Path(raw))
            wal_line = "None"
            if rep.wal_header is not None:
                wal_line = (
                    f"magic={rep.wal_header.magic_hex}, ver={rep.wal_header.format_version}, "
                    f"page={rep.wal_header.page_size}, ckpt={rep.wal_header.checkpoint_seq}, "
                    f"est_frames={rep.wal_header.estimated_frames}"
                )
            self.inspector_summary_box.setPlainText(
                f"SQLite DB: {rep.db_path} ({rep.size_bytes} bytes)\n"
                f"WAL: {rep.wal_exists} ({rep.wal_size_bytes} B) | "
                f"SHM: {rep.shm_exists} | Journal: {rep.journal_exists}\n"
                f"WAL Header: {wal_line}"
            )
            _populate_table(
                self.sqlite_tables_table,
                ["Table Name", "Row Count", "Columns"],
                [[t.name, str(t.row_count), ", ".join(t.columns)] for t in rep.tables],
            )
        except FileNotFoundError as exc:
            self._show_error("SQLite Error", str(exc))

    # ------------------------------------------------------------------
    # Tab 4: Carving, Search, Timeline & Report
    # ------------------------------------------------------------------
    def _build_workflow_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        form = QFormLayout()
        self.wf_case_input = QLineEdit()
        self.wf_case_input.setPlaceholderText("Case ID (e.g., CASE_0001)")

        carve_row = QHBoxLayout()
        self.carve_source_input = QLineEdit()
        self.carve_source_input.setPlaceholderText("Source binary or disk image path")
        self.carve_browse_btn = QPushButton("Browse...")
        self.carve_run_btn = QPushButton("Carve Signatures")
        self.inspect_carved_db_btn = QPushButton("Inspect Carved DB")
        self.inspect_carved_db_btn.setEnabled(False)
        carve_row.addWidget(self.carve_source_input, stretch=1)
        carve_row.addWidget(self.carve_browse_btn)
        carve_row.addWidget(self.carve_run_btn)
        carve_row.addWidget(self.inspect_carved_db_btn)

        search_row = QHBoxLayout()
        self.search_dir_input = QLineEdit(str(self.base_dir))
        self.search_query_input = QLineEdit()
        self.search_query_input.setPlaceholderText("Keyword or log term")
        self.search_run_btn = QPushButton("Search Text")
        search_row.addWidget(self.search_dir_input, stretch=1)
        search_row.addWidget(self.search_query_input, stretch=1)
        search_row.addWidget(self.search_run_btn)

        action_row = QHBoxLayout()
        self.timeline_btn = QPushButton("Build Case Timeline")
        self.report_btn = QPushButton("Generate Markdown Report")
        action_row.addWidget(self.timeline_btn)
        action_row.addWidget(self.report_btn)

        form.addRow("Case ID:", self.wf_case_input)
        form.addRow("Carve Source:", carve_row)
        form.addRow("Search Dir / Query:", search_row)
        form.addRow("Case Actions:", action_row)
        layout.addLayout(form)

        self.workflow_output_box = QTextEdit()
        self.workflow_output_box.setReadOnly(True)
        layout.addWidget(self.workflow_output_box, stretch=1)

        self.timeline_table = QTableWidget()
        layout.addWidget(QLabel("Timeline Events:"))
        layout.addWidget(self.timeline_table, stretch=1)

        self.carve_browse_btn.clicked.connect(self._browse_carve_source)
        self.carve_run_btn.clicked.connect(self._on_carve)
        self.inspect_carved_db_btn.clicked.connect(self._on_inspect_carved_db)
        self.search_run_btn.clicked.connect(self._on_search)
        self.timeline_btn.clicked.connect(self._on_timeline)
        self.report_btn.clicked.connect(self._on_report)
        self.tabs.addTab(tab, "Carve, Search && Report")

    def _sync_case_id(self, case_id: str) -> None:
        clean_id = case_id.strip()
        if not clean_id:
            return
        for field in (self.hash_case_input, self.wf_case_input):
            if not field.text().strip():
                field.setText(clean_id)
        idx = self.case_combo.findText(clean_id)
        if idx >= 0:
            self.case_combo.setCurrentIndex(idx)

    def _browse_carve_source(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Binary or Image to Carve")
        if path:
            self.carve_source_input.setText(path)

    def _on_carve(self) -> None:
        case_id = self.wf_case_input.text().strip()
        src = self.carve_source_input.text().strip()
        if not case_id or not src:
            self._show_error("Missing Input", "Provide both Case ID and source file path.")
            return
        try:
            arts = carve_file_signatures(
                source_path=Path(src),
                case_dir=self._case_dir(case_id),
                investigator=self.case_investigator_input.text().strip() or "Investigator",
                log_custody=True,
            )
            self._last_carved_artifacts = arts
            has_sqlite = any(a.file_type == "SQLite Database" for a in arts)
            self.inspect_carved_db_btn.setEnabled(has_sqlite)

            lines = [f"Carved {len(arts)} artifact(s):"]
            for a in arts:
                lines.append(
                    f"- [{a.file_type}] {a.start_offset}..{a.end_offset} ({a.size_bytes} B) -> {a.output_path}"
                )
            self.workflow_output_box.setPlainText("\n".join(lines))
            self._sync_case_id(case_id)
            self.refresh_cases()
            self._on_load_custody()
        except (FileNotFoundError, ValueError) as exc:
            self._show_error("Carve Error", str(exc))

    def _on_inspect_carved_db(self) -> None:
        sqlite_arts = [
            a for a in self._last_carved_artifacts if a.file_type == "SQLite Database"
        ]
        if not sqlite_arts:
            self._show_error("No Carved Database", "Carve an image containing a SQLite DB first.")
            return
        self.sqlite_file_input.setText(sqlite_arts[0].output_path)
        self.tabs.setCurrentIndex(2)
        self._on_inspect_sqlite()

    def _on_search(self) -> None:
        target_dir = Path(self.search_dir_input.text().strip() or ".").expanduser().resolve()
        query = self.search_query_input.text().strip()
        if not query:
            self._show_error("Missing Query", "Enter a search keyword or phrase.")
            return
        try:
            hits = search_directory_text(target_dir, query=query)
            lines = [f"Found {len(hits)} match(es) for '{query}':"]
            for h in hits[:100]:
                lines.append(f"- {h.file_path}:{h.line_number}: {h.snippet}")
            self.workflow_output_box.setPlainText("\n".join(lines))
        except FileNotFoundError as exc:
            self._show_error("Search Error", str(exc))

    def _on_timeline(self) -> None:
        case_id = self.wf_case_input.text().strip()
        if not case_id:
            self._show_error("Missing Case ID", "Enter a Case ID first.")
            return
        try:
            events = build_case_timeline(self._case_dir(case_id))
            _populate_table(
                self.timeline_table,
                ["Timestamp (UTC)", "Source", "Event", "Target", "Details"],
                [
                    [ev.timestamp_utc, ev.source, ev.event_type, ev.target, ev.details]
                    for ev in events[:200]
                ],
            )
            self.workflow_output_box.setPlainText(
                f"Loaded {len(events)} timeline event(s) for {case_id} into Timeline Events table."
            )
        except FileNotFoundError as exc:
            self._show_error("Timeline Error", str(exc))

    def _on_report(self) -> None:
        case_id = self.wf_case_input.text().strip()
        if not case_id:
            self._show_error("Missing Case ID", "Enter a Case ID first.")
            return
        try:
            out_path = generate_case_report(
                self._case_dir(case_id),
                investigator=self.case_investigator_input.text().strip() or None,
                log_custody=True,
            )
            preview = out_path.read_text(encoding="utf-8")
            self.workflow_output_box.setPlainText(
                f"Report generated:\n{out_path}\n\n--- Report Preview ---\n{preview}"
            )
            self._sync_case_id(case_id)
            self.refresh_cases()
            self._on_load_custody()
        except FileNotFoundError as exc:
            self._show_error("Report Error", str(exc))


def launch_gui(base_dir: Path | None = None) -> int:
    """Create and run the PySide6 QApplication event loop."""
    app = QApplication.instance()
    owns_app = app is None
    qt_app = app if isinstance(app, QApplication) else QApplication(sys.argv)
    window = EvidexMainWindow(base_dir=base_dir)
    window.show()
    if owns_app:
        return int(qt_app.exec())
    return 0


if __name__ == "__main__":
    raise SystemExit(launch_gui())