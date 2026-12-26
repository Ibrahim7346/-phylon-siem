#!/usr/bin/env python3
"""Create and verify a private, timestamped PHYLON SQLite backup."""

import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.database.config import DATABASE_PATH


BACKUP_DIR = DATABASE_PATH.parent / "backups"


def create_database_backup(
    source_path: Path,
    backup_dir: Path,
) -> Path:
    """Create a verified SQLite backup without overwriting existing files."""
    source_path = Path(source_path)
    backup_dir = Path(backup_dir)

    if not source_path.is_file():
        raise FileNotFoundError(f"Database not found: {source_path}")

    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup_dir.chmod(0o700)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup_path = backup_dir / f"phylon-{timestamp}.db"

    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=".phylon-backup-",
        suffix=".tmp",
        dir=backup_dir,
    )
    os.close(file_descriptor)
    temporary_path = Path(temporary_name)

    source_connection = None
    destination_connection = None

    try:
        source_connection = sqlite3.connect(str(source_path))
        destination_connection = sqlite3.connect(str(temporary_path))

        source_connection.backup(destination_connection)

        integrity_result = destination_connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()

        if integrity_result != ("ok",):
            raise sqlite3.DatabaseError(
                f"Backup integrity check failed: {integrity_result}"
            )

        destination_connection.close()
        destination_connection = None

        source_connection.close()
        source_connection = None

        temporary_path.chmod(0o600)

        # Atomic creation that refuses to replace an existing backup.
        os.link(temporary_path, backup_path)
        return backup_path

    finally:
        if destination_connection is not None:
            destination_connection.close()

        if source_connection is not None:
            source_connection.close()

        temporary_path.unlink(missing_ok=True)


def main() -> int:
    try:
        backup_path = create_database_backup(
            DATABASE_PATH,
            BACKUP_DIR,
        )
    except (OSError, sqlite3.Error) as exc:
        print(f"ERROR: Backup failed: {exc}", file=sys.stderr)
        return 1

    print("PHYLON SENTINEL — Database Backup")
    print("=" * 42)
    print(f"Backup: {backup_path}")
    print(f"Size: {backup_path.stat().st_size:,} bytes")
    print("Integrity check: passed")
    print("Permissions: 0600")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
