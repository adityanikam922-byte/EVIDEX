"""Offscreen unit tests for EVIDEX PySide6 main window."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from PySide6.QtWidgets import QApplication

from evidex.core.case_manager import create_case
from evidex.gui.main_window import EvidexMainWindow


def test_mainwindow_loads_cases_and_creates_case(tmp_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    owns_app = app is None
    qt_app = app if isinstance(app, QApplication) else QApplication([])

    create_case(title="Initial Case", investigator="Aditya", base_dir=tmp_path)

    window = EvidexMainWindow(base_dir=tmp_path)
    try:
        assert window.case_combo.count() == 1
        assert window.case_combo.itemText(0) == "CASE_0001"

        window.case_title_input.setText("Second GUI Case")
        window.case_investigator_input.setText("Aditya")
        window.case_notes_input.setText("Offscreen test")
        window._on_create_case()

        assert window.case_combo.count() == 2
        assert window.case_combo.itemText(1) == "CASE_0002"
    finally:
        window.close()
        if owns_app:
            qt_app.quit()


def test_mainwindow_carve_updates_custody_table(tmp_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    owns_app = app is None
    qt_app = app if isinstance(app, QApplication) else QApplication([])

    create_case(title="Carve GUI Case", investigator="Aditya", base_dir=tmp_path)
    blob = tmp_path / "sample.bin"
    png = b"\x89PNG\r\n\x1a\n" + b"\x00\x01" + b"IEND\xaeB`\x82"
    blob.write_bytes(b"PREFIX" + png + b"SUFFIX")

    window = EvidexMainWindow(base_dir=tmp_path)
    try:
        window.wf_case_input.setText("CASE_0001")
        window.carve_source_input.setText(str(blob))
        window._on_carve()

        assert window.custody_table.rowCount() >= 1
        assert "Carved 1 artifact(s)" in window.workflow_output_box.toPlainText()
    finally:
        window.close()
        if owns_app:
            qt_app.quit()


def test_mainwindow_timeline_and_report_preview(tmp_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    owns_app = app is None
    qt_app = app if isinstance(app, QApplication) else QApplication([])

    create_case(title="Report GUI Case", investigator="Aditya", base_dir=tmp_path)

    window = EvidexMainWindow(base_dir=tmp_path)
    try:
        window.wf_case_input.setText("CASE_0001")
        window._on_timeline()
        assert window.timeline_table.rowCount() >= 1

        window._on_report()
        output = window.workflow_output_box.toPlainText()
        assert "Report generated:" in output
        assert "--- Report Preview ---" in output
        assert "Report GUI Case" in output
    finally:
        window.close()
        if owns_app:
            qt_app.quit()


def test_mainwindow_compute_and_verify_hash(tmp_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    owns_app = app is None
    qt_app = app if isinstance(app, QApplication) else QApplication([])

    create_case(title="Hash GUI Case", investigator="Aditya", base_dir=tmp_path)
    evidence_file = tmp_path / "evidence.txt"
    payload = b"forensic-evidence-payload"
    evidence_file.write_bytes(payload)
    expected_digest = hashlib.sha256(payload).hexdigest()

    window = EvidexMainWindow(base_dir=tmp_path)
    try:
        window.hash_file_input.setText(str(evidence_file))
        window.hash_case_input.setText("CASE_0001")
        window._on_compute_hash()
        assert expected_digest in window.hash_output_box.toPlainText()

        window.expected_hash_input.setText(expected_digest)
        window._on_verify_hash()
        assert "Status: MATCHED" in window.hash_output_box.toPlainText()

        window.expected_hash_input.setText("0" * 64)
        window._on_verify_hash()
        assert "Status: MISMATCH" in window.hash_output_box.toPlainText()
    finally:
        window.close()
        if owns_app:
            qt_app.quit()