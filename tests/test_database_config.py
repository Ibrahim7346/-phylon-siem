from sqlalchemy import create_engine, inspect, text

from engine.database.base import Base
from engine.database import models  # noqa: F401
from engine.database.config import _ensure_collector_checkpoint_fingerprint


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
