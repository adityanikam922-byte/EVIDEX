"""Unit tests for EVIDEX SQLite and WAL forensic inspection."""

import sqlite3
from pathlib import Path

from evidex.core.sqlite_forensics import inspect_sqlite_db


def test_inspect_sqlite_db_and_wal(tmp_path: Path) -> None:
    db_path = tmp_path / "artifacts.db"
    wal_path = Path(f"{db_path}-wal")

    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE history (id INTEGER PRIMARY KEY, url TEXT)")
        conn.execute("INSERT INTO history (url) VALUES (?)", ("https://example.test",))
        conn.commit()

    wal_path.write_bytes(b"SQLite-WAL-test-bytes")

    report = inspect_sqlite_db(db_path)
    assert report.wal_exists is True
    assert report.wal_size_bytes > 0
    assert len(report.tables) == 1
    assert report.tables[0].name == "history"
    assert report.tables[0].row_count == 1
    assert report.tables[0].columns == ["id", "url"]


def test_inspect_missing_sqlite_db_raises(tmp_path: Path) -> None:
    missing = tmp_path / "missing.db"
    try:
        inspect_sqlite_db(missing)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Expected FileNotFoundError for missing SQLite DB")