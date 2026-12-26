import stat

from sqlalchemy import create_engine, inspect, text

from engine.database.base import Base
from engine.database import models  # noqa: F401
from engine.database.config import (
    _ensure_collector_checkpoint_fingerprint,
    _secure_database_directory,
    _secure_database_file,
)


def test_new_database_has_collector_checkpoint_fingerprint():
    test_engine = create_engine("sqlite://")

    try:
        Base.metadata.create_all(test_engine)

        columns = {
            column["name"]
            for column in inspect(test_engine).get_columns(
                "collector_checkpoints"
            )
        }

        assert "content_fingerprint" in columns
    finally:
        test_engine.dispose()


def test_migration_adds_fingerprint_without_losing_checkpoint():
    test_engine = create_engine("sqlite://")

    try:
        with test_engine.begin() as connection:
            connection.exec_driver_sql(
                """
                CREATE TABLE collector_checkpoints (
                    source_id VARCHAR(255) PRIMARY KEY,
                    device_id BIGINT,
                    inode BIGINT,
                    byte_offset BIGINT NOT NULL,
                    updated_at VARCHAR(40) NOT NULL
                )
                """
            )
            connection.execute(
                text(
                    """
                    INSERT INTO collector_checkpoints (
                        source_id, device_id, inode, byte_offset, updated_at
                    )
                    VALUES (
                        'linux-auth-test', 10, 20, 4096, '2026-11-21T10:00:00'
                    )
                    """
                )
            )

        _ensure_collector_checkpoint_fingerprint(test_engine)

        columns = {
            column["name"]
            for column in inspect(test_engine).get_columns(
                "collector_checkpoints"
            )
        }
        assert "content_fingerprint" in columns

        with test_engine.connect() as connection:
            checkpoint = connection.execute(
                text(
                    """
                    SELECT source_id, device_id, inode, byte_offset,
                           content_fingerprint
                    FROM collector_checkpoints
                    WHERE source_id = 'linux-auth-test'
                    """
                )
            ).one()

        assert checkpoint.source_id == "linux-auth-test"
        assert checkpoint.device_id == 10
        assert checkpoint.inode == 20
        assert checkpoint.byte_offset == 4096
        assert checkpoint.content_fingerprint is None

        # Running the migration again must be safe.
        _ensure_collector_checkpoint_fingerprint(test_engine)

    finally:
        test_engine.dispose()



def test_database_directory_permissions_are_restricted(tmp_path):
    directory = tmp_path / "data"
    directory.mkdir()
    directory.chmod(0o755)

    _secure_database_directory(directory)

    assert stat.S_IMODE(directory.stat().st_mode) == 0o700


def test_database_file_permissions_are_restricted(tmp_path):
    database = tmp_path / "phylon.db"
    database.write_bytes(b"test database")
    database.chmod(0o644)

    _secure_database_file(database)

    assert stat.S_IMODE(database.stat().st_mode) == 0o600


def test_create_tables_registers_connector_registry_migration(monkeypatch):
    from engine.database import config as database_config

    test_engine = create_engine("sqlite://")
    monkeypatch.setattr(database_config, "engine", test_engine)

    try:
        database_config.create_tables()

        inspector = inspect(test_engine)

        assert "connector_registry" in inspector.get_table_names()

        with test_engine.connect() as connection:
            migration = connection.execute(
                text(
                    """
                    SELECT version
                    FROM schema_migrations
                    WHERE version = '20261214_connector_registry'
                    """
                )
            ).scalar_one_or_none()

        assert migration == "20261214_connector_registry"

        with test_engine.connect() as connection:
            audit_migration = connection.execute(
                text(
                    """
                    SELECT version
                    FROM schema_migrations
                    WHERE version = '20261216_security_audit_integrity'
                    """
                )
            ).scalar_one_or_none()

            audit_triggers = {
                row[0]
                for row in connection.execute(
                    text(
                        """
                        SELECT name
                        FROM sqlite_master
                        WHERE type = 'trigger'
                          AND name LIKE 'trg_security_audit_events_%'
                        """
                    )
                )
            }

        assert audit_migration == "20261216_security_audit_integrity"

        audit_columns = {
            column["name"]
            for column in inspector.get_columns("security_audit_events")
        }
        assert "previous_integrity_hash" in audit_columns
        assert "integrity_hash" in audit_columns

        assert {
            "trg_security_audit_events_no_update",
            "trg_security_audit_events_no_delete",
            "trg_security_audit_events_chain_insert",
        }.issubset(audit_triggers)

    finally:
        test_engine.dispose()
