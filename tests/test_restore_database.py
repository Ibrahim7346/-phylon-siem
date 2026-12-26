import sqlite3
import stat

import pytest

from scripts.restore_database import restore_database


def create_test_database(path):
    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE evidence (
                id INTEGER PRIMARY KEY,
                payload TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "INSERT INTO evidence (payload) VALUES (?)",
            ("test evidence",),
        )


def test_restore_creates_verified_database(tmp_path):
    source = tmp_path / "backup.db"
    destination = tmp_path / "recovered.db"
    create_test_database(source)

    restored = restore_database(source, destination)

    assert restored == destination
    assert restored.is_file()

    with sqlite3.connect(restored) as connection:
        assert connection.execute(
            "SELECT payload FROM evidence"
        ).fetchone() == ("test evidence",)

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone() == ("ok",)

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


def test_restore_uses_private_file_permissions(tmp_path):
    source = tmp_path / "backup.db"
    destination = tmp_path / "recovered.db"
    create_test_database(source)

    restored = restore_database(source, destination)

    assert stat.S_IMODE(restored.stat().st_mode) == 0o600


def test_restore_does_not_overwrite_existing_destination(tmp_path):
    source = tmp_path / "backup.db"
    destination = tmp_path / "recovered.db"
    create_test_database(source)
    destination.write_bytes(b"preserve existing file")

    with pytest.raises(FileExistsError):
        restore_database(source, destination)

    assert destination.read_bytes() == b"preserve existing file"


def test_restore_rejects_same_source_and_destination(tmp_path):
    source = tmp_path / "backup.db"
    create_test_database(source)

    with pytest.raises(ValueError):
        restore_database(source, source)


def test_restore_rejects_missing_source(tmp_path):
    with pytest.raises(FileNotFoundError):
        restore_database(
            tmp_path / "missing.db",
            tmp_path / "recovered.db",
        )


def test_restore_rejects_corrupt_backup_and_leaves_no_output(tmp_path):
    source = tmp_path / "corrupt.db"
    destination = tmp_path / "recovered.db"
    source.write_bytes(b"not a SQLite database")

    with pytest.raises(sqlite3.DatabaseError):
        restore_database(source, destination)

    assert not destination.exists()
    assert list(tmp_path.glob(".phylon-restore-*.tmp")) == []


def test_restore_rejects_missing_destination_directory(tmp_path):
    source = tmp_path / "backup.db"
    create_test_database(source)

    with pytest.raises(FileNotFoundError):
        restore_database(
            source,
            tmp_path / "missing" / "recovered.db",
        )
