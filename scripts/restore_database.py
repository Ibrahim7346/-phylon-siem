#!/usr/bin/env python3
"""Restore a SQLite backup to a separate, verified database file."""

import argparse
import os
import sqlite3
import tempfile
from pathlib import Path


def _verify_database(connection: sqlite3.Connection) -> None:
    """Reject databases that fail integrity or foreign-key checks."""
    integrity = connection.execute("PRAGMA integrity_check").fetchall()

    if integrity != [("ok",)]:
        raise sqlite3.DatabaseError(
            f"Database integrity check failed: {integrity}"
        )

    violations = connection.execute("PRAGMA foreign_key_check").fetchall()

    if violations:
        raise sqlite3.DatabaseError(
            f"Database contains foreign-key violations: {violations[:10]}"
        )


def restore_database(
    source_path: Path,
    destination_path: Path,
) -> Path:
    """Restore a verified backup without overwriting an existing file."""
    source_path = Path(source_path).resolve()
    destination_path = Path(destination_path).resolve()

    if not source_path.is_file():
        raise FileNotFoundError(f"Backup not found: {source_path}")

    if source_path == destination_path:
        raise ValueError("Source and destination must be different files.")

    if destination_path.exists():
        raise FileExistsError(
            f"Destination already exists: {destination_path}"
        )

    if not destination_path.parent.is_dir():
        raise FileNotFoundError(
            f"Destination directory does not exist: {destination_path.parent}"
        )

    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=".phylon-restore-",
        suffix=".tmp",
        dir=destination_path.parent,
    )
    os.close(file_descriptor)
    temporary_path = Path(temporary_name)

    source_connection = None
    destination_connection = None

    try:
        source_uri = source_path.as_uri() + "?mode=ro"
        source_connection = sqlite3.connect(source_uri, uri=True)
        destination_connection = sqlite3.connect(str(temporary_path))

        _verify_database(source_connection)
        source_connection.backup(destination_connection)
        _verify_database(destination_connection)

        destination_connection.close()
        destination_connection = None

        source_connection.close()
        source_connection = None

        temporary_path.chmod(0o600)

        # Atomic creation that refuses to replace an existing destination.
        os.link(temporary_path, destination_path)

        return destination_path

    finally:
        if destination_connection is not None:
            destination_connection.close()

        if source_connection is not None:
            source_connection.close()

        temporary_path.unlink(missing_ok=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Restore a PHYLON SQLite backup to a separate file."
    )
    parser.add_argument("backup", type=Path, help="Source backup database")
    parser.add_argument(
        "destination",
        type=Path,
        help="New recovered database path; must not already exist",
    )
    args = parser.parse_args(argv)

    try:
        restored_path = restore_database(
            args.backup,
            args.destination,
        )
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f"ERROR: Restore failed: {exc}\n")

    print("PHYLON SENTINEL — Database Restore")
    print("=" * 42)
    print(f"Recovered database: {restored_path}")
    print(f"Size: {restored_path.stat().st_size:,} bytes")
    print("Integrity check: passed")
    print("Foreign-key check: passed")
    print("Permissions: 0600")
    print("Original backup: unchanged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
