import sqlite3
import stat
from datetime import datetime, timezone

import pytest

import scripts.backup_database as backup_module
from scripts.backup_database import create_database_backup


def create_test_database(path):
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE evidence (id INTEGER PRIMARY KEY, payload TEXT)"
        )
        connection.execute(
            "INSERT INTO evidence (payload) VALUES (?)",
            ("test evidence",),
        )


def test_backup_preserves_database_and_passes_integrity_check(tmp_path):
    source = tmp_path / "source.db"
    backup_dir = tmp_path / "backups"
    create_test_database(source)

    backup = create_database_backup(source, backup_dir)

    assert backup.is_file()

    with sqlite3.connect(backup) as connection:
        assert connection.execute(
            "SELECT payload FROM evidence"
        ).fetchone() == ("test evidence",)

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone() == ("ok",)


def test_backup_uses_private_permissions(tmp_path):
    source = tmp_path / "source.db"
    backup_dir = tmp_path / "backups"
    create_test_database(source)

    backup = create_database_backup(source, backup_dir)

    assert stat.S_IMODE(backup_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600


def test_backup_does_not_overwrite_existing_backup(tmp_path, monkeypatch):
    source = tmp_path / "source.db"
    backup_dir = tmp_path / "backups"
    create_test_database(source)

    class FixedDateTime:
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)

    monkeypatch.setattr(backup_module, "datetime", FixedDateTime)

    backup_dir.mkdir()
    existing = backup_dir / "phylon-20261211T120000000000Z.db"
    existing.write_bytes(b"existing backup must remain unchanged")

    with pytest.raises(FileExistsError):
        create_database_backup(source, backup_dir)

    assert existing.read_bytes() == b"existing backup must remain unchanged"


def test_backup_rejects_missing_source(tmp_path):
    with pytest.raises(FileNotFoundError):
        create_database_backup(
            tmp_path / "missing.db",
            tmp_path / "backups",
        )
