import pytest

from sqlalchemy import create_engine, text

from engine.database.base import Base
from engine.database import models  # noqa: F401
from engine.database.migrations import (
    CONNECTOR_REGISTRY_MIGRATION,
    migrate_connector_registry,
)


@pytest.fixture
def registry_engine():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)

    with engine.begin() as connection:
        connection.execute(text("""
            INSERT INTO analyst_users (
                user_id, username, password_hash, role, enabled, created_at
            ) VALUES (
                'admin-001', 'migration.admin', 'test-hash',
                'admin', 1, '2026-12-12T00:00:00Z'
            )
        """))

        connection.execute(text("""
            INSERT INTO connector_registry (
                connector_id, name, connector_type, enabled,
                configuration, created_at, updated_at, created_by_user_id
            ) VALUES (
                'connector-001', 'Wazuh Local', 'wazuh_jsonl', 0,
                '{"path":"/tmp/alerts.json"}',
                '2026-12-12T00:00:00Z',
                '2026-12-12T00:00:00Z',
                'admin-001'
            )
        """))

    yield engine
    engine.dispose()


def test_connector_registry_migration_validates_and_registers(
    registry_engine,
):
    migrate_connector_registry(registry_engine)

    with registry_engine.connect() as connection:
        version_count = connection.execute(text("""
            SELECT COUNT(*) FROM schema_migrations
            WHERE version = :version
        """), {"version": CONNECTOR_REGISTRY_MIGRATION}).scalar_one()

        connector = connection.execute(text("""
            SELECT connector_id, name, connector_type, enabled, configuration
            FROM connector_registry
            WHERE connector_id = 'connector-001'
        """)).one()

    assert version_count == 1
    assert connector.connector_id == "connector-001"
    assert connector.name == "Wazuh Local"
    assert connector.connector_type == "wazuh_jsonl"
    assert connector.enabled == 0
    assert connector.configuration == '{"path":"/tmp/alerts.json"}'


def test_connector_registry_migration_is_idempotent(registry_engine):
    migrate_connector_registry(registry_engine)
    migrate_connector_registry(registry_engine)

    with registry_engine.connect() as connection:
        assert connection.execute(text("""
            SELECT COUNT(*) FROM schema_migrations
            WHERE version = :version
        """), {"version": CONNECTOR_REGISTRY_MIGRATION}).scalar_one() == 1

        assert connection.execute(text(
            "SELECT COUNT(*) FROM connector_registry"
        )).scalar_one() == 1


@pytest.mark.parametrize("invalid_configuration", ["{invalid", "[]", '"text"', "null"])
def test_connector_registry_migration_rejects_invalid_configuration(
    registry_engine,
    invalid_configuration,
):
    with registry_engine.begin() as connection:
        connection.execute(text("""
            UPDATE connector_registry
            SET configuration = :configuration
            WHERE connector_id = 'connector-001'
        """), {"configuration": invalid_configuration})

    with pytest.raises(RuntimeError, match="configuration"):
        migrate_connector_registry(registry_engine)

    with registry_engine.connect() as connection:
        version_table = connection.execute(text("""
            SELECT 1 FROM sqlite_master
            WHERE type='table' AND name='schema_migrations'
        """)).first()

    # A failed migration must not leave its version recorded.
    if version_table is not None:
        with registry_engine.connect() as connection:
            assert connection.execute(text("""
                SELECT COUNT(*) FROM schema_migrations
                WHERE version = :version
            """), {"version": CONNECTOR_REGISTRY_MIGRATION}).scalar_one() == 0


def test_connector_registry_migration_rejects_missing_table():
    engine = create_engine("sqlite://")

    try:
        with pytest.raises(RuntimeError, match="requires connector_registry"):
            migrate_connector_registry(engine)
    finally:
        engine.dispose()
