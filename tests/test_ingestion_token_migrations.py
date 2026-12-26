import pytest

from sqlalchemy import create_engine, text

from engine.database.base import Base
from engine.database import models  # noqa: F401
from engine.database.migrations import (
    INGESTION_TOKENS_MIGRATION,
    migrate_ingestion_tokens,
)


@pytest.fixture
def ingestion_engine():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)

    with engine.begin() as connection:
        connection.execute(text("""
            INSERT INTO analyst_users (
                user_id, username, password_hash, role, enabled, created_at
            ) VALUES (
                'admin-001', 'ingestion.admin', 'test-hash',
                'admin', 1, '2026-12-20T00:00:00Z'
            )
        """))

        connection.execute(text("""
            INSERT INTO ingestion_tokens (
                token_id, label, token_hash, created_by_user_id,
                created_at, expires_at
            ) VALUES (
                'token-001', 'Production collector', :token_hash,
                'admin-001', '2026-12-20T00:00:00Z',
                '2027-03-20T00:00:00Z'
            )
        """), {"token_hash": "a" * 64})

    yield engine
    engine.dispose()


def test_ingestion_token_migration_validates_and_registers(
    ingestion_engine,
):
    migrate_ingestion_tokens(ingestion_engine)

    with ingestion_engine.connect() as connection:
        version_count = connection.execute(text("""
            SELECT COUNT(*) FROM schema_migrations
            WHERE version = :version
        """), {"version": INGESTION_TOKENS_MIGRATION}).scalar_one()

        token = connection.execute(text("""
            SELECT token_id, label, token_hash, created_by_user_id
            FROM ingestion_tokens
            WHERE token_id = 'token-001'
        """)).one()

    assert version_count == 1
    assert token.token_id == "token-001"
    assert token.label == "Production collector"
    assert token.token_hash == "a" * 64
    assert token.created_by_user_id == "admin-001"


def test_ingestion_token_migration_is_idempotent(ingestion_engine):
    migrate_ingestion_tokens(ingestion_engine)
    migrate_ingestion_tokens(ingestion_engine)

    with ingestion_engine.connect() as connection:
        assert connection.execute(text("""
            SELECT COUNT(*) FROM schema_migrations
            WHERE version = :version
        """), {"version": INGESTION_TOKENS_MIGRATION}).scalar_one() == 1

        assert connection.execute(text(
            "SELECT COUNT(*) FROM ingestion_tokens"
        )).scalar_one() == 1


def test_ingestion_token_migration_rejects_missing_table():
    engine = create_engine("sqlite://")

    try:
        with pytest.raises(
            RuntimeError,
            match="requires ingestion_tokens",
        ):
            migrate_ingestion_tokens(engine)
    finally:
        engine.dispose()


def test_ingestion_token_migration_rejects_missing_index(
    ingestion_engine,
):
    with ingestion_engine.begin() as connection:
        connection.execute(text(
            "DROP INDEX ix_ingestion_tokens_creator"
        ))

    with pytest.raises(RuntimeError, match="indexes are missing"):
        migrate_ingestion_tokens(ingestion_engine)

    with ingestion_engine.connect() as connection:
        migration_table_exists = connection.execute(text("""
            SELECT 1 FROM sqlite_master
            WHERE type = 'table' AND name = 'schema_migrations'
        """)).first()

        if migration_table_exists is not None:
            version_count = connection.execute(text("""
                SELECT COUNT(*) FROM schema_migrations
                WHERE version = :version
            """), {"version": INGESTION_TOKENS_MIGRATION}).scalar_one()
            assert version_count == 0


def test_ingestion_token_migration_rejects_invalid_existing_data(
    ingestion_engine,
):
    with ingestion_engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA ignore_check_constraints=ON")
        connection.execute(text("""
            UPDATE ingestion_tokens
            SET label = '   '
            WHERE token_id = 'token-001'
        """))
        connection.commit()
        connection.exec_driver_sql("PRAGMA ignore_check_constraints=OFF")

    with pytest.raises(RuntimeError, match="Invalid ingestion-token data"):
        migrate_ingestion_tokens(ingestion_engine)

    with ingestion_engine.connect() as connection:
        migration_table_exists = connection.execute(text("""
            SELECT 1 FROM sqlite_master
            WHERE type = 'table' AND name = 'schema_migrations'
        """)).first()

        if migration_table_exists is not None:
            version_count = connection.execute(text("""
                SELECT COUNT(*) FROM schema_migrations
                WHERE version = :version
            """), {"version": INGESTION_TOKENS_MIGRATION}).scalar_one()
            assert version_count == 0
