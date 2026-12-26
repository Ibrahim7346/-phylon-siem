import hashlib
import json

import pytest

from sqlalchemy import create_engine, text

from engine.database import models  # noqa: F401
from engine.database.base import Base
from engine.database.migrations import (
    AI_ANALYSIS_RECORDS_MIGRATION,
    migrate_ai_analysis_records,
)


@pytest.fixture
def ai_analysis_engine():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


def insert_valid_ai_analysis_record(engine):
    snapshot = {"incident_id": "incident-001", "events": []}
    canonical = json.dumps(
        snapshot,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    snapshot_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    with engine.begin() as connection:
        connection.execute(text("""
            INSERT INTO analyst_users (
                user_id, username, password_hash, role, enabled, created_at
            ) VALUES (
                'analyst-001', 'test.analyst', 'test-hash',
                'analyst', 1, '2026-12-21T00:00:00Z'
            )
        """))
        connection.execute(text("""
            INSERT INTO incidents (
                incident_id, title, description, severity,
                correlation_basis, first_seen, last_seen,
                detection_ids, rule_ids, event_ids, status, created_at
            ) VALUES (
                'incident-001', 'Test incident', 'Test description', 'high',
                'shared_source_host', '2026-12-21T00:00:00Z',
                '2026-12-21T00:00:00Z', '[]', '[]', '[]', 'open',
                '2026-12-21T00:00:00Z'
            )
        """))
        connection.execute(text("""
            INSERT INTO ai_analysis_records (
                analysis_id, incident_id, requested_by_user_id,
                provider, model, prompt_version, evidence_snapshot_version,
                evidence_snapshot, evidence_snapshot_hash, result,
                status, failure_code, created_at
            ) VALUES (
                'analysis-001', 'incident-001', 'analyst-001',
                'test-provider', 'test-model', 'v1', 'v1',
                :snapshot, :snapshot_hash, '{"summary":"Test"}',
                'succeeded', NULL, '2026-12-21T00:00:00Z'
            )
        """), {
            "snapshot": json.dumps(snapshot),
            "snapshot_hash": snapshot_hash,
        })


def test_ai_analysis_migration_validates_and_registers(
    ai_analysis_engine,
):
    migrate_ai_analysis_records(ai_analysis_engine)

    with ai_analysis_engine.connect() as connection:
        version_count = connection.execute(text("""
            SELECT COUNT(*) FROM schema_migrations
            WHERE version = :version
        """), {"version": AI_ANALYSIS_RECORDS_MIGRATION}).scalar_one()

    assert version_count == 1


def test_ai_analysis_migration_is_idempotent(ai_analysis_engine):
    migrate_ai_analysis_records(ai_analysis_engine)
    migrate_ai_analysis_records(ai_analysis_engine)

    with ai_analysis_engine.connect() as connection:
        assert connection.execute(text("""
            SELECT COUNT(*) FROM schema_migrations
            WHERE version = :version
        """), {"version": AI_ANALYSIS_RECORDS_MIGRATION}).scalar_one() == 1


def test_ai_analysis_migration_rejects_missing_table():
    engine = create_engine("sqlite://")

    try:
        with pytest.raises(
            RuntimeError,
            match="requires ai_analysis_records",
        ):
            migrate_ai_analysis_records(engine)

        with engine.connect() as connection:
            exists = connection.execute(text("""
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'schema_migrations'
            """)).first()

        assert exists is None
    finally:
        engine.dispose()


def test_ai_analysis_migration_rejects_missing_index(
    ai_analysis_engine,
):
    with ai_analysis_engine.begin() as connection:
        connection.execute(text(
            "DROP INDEX ix_ai_analysis_incident_timeline"
        ))

    with pytest.raises(RuntimeError, match="indexes are missing"):
        migrate_ai_analysis_records(ai_analysis_engine)

    with ai_analysis_engine.connect() as connection:
        migration_table = connection.execute(text("""
            SELECT 1 FROM sqlite_master
            WHERE type = 'table' AND name = 'schema_migrations'
        """)).first()

    assert migration_table is None


def test_ai_analysis_migration_rejects_missing_immutability_trigger(
    ai_analysis_engine,
):
    with ai_analysis_engine.begin() as connection:
        connection.execute(text(
            "DROP TRIGGER trg_ai_analysis_records_no_delete"
        ))

    with pytest.raises(RuntimeError, match="immutability triggers are missing"):
        migrate_ai_analysis_records(ai_analysis_engine)

    with ai_analysis_engine.connect() as connection:
        migration_table = connection.execute(text("""
            SELECT 1 FROM sqlite_master
            WHERE type = 'table' AND name = 'schema_migrations'
        """)).first()

    assert migration_table is None


def test_ai_analysis_migration_accepts_valid_existing_record(
    ai_analysis_engine,
):
    insert_valid_ai_analysis_record(ai_analysis_engine)

    migrate_ai_analysis_records(ai_analysis_engine)

    with ai_analysis_engine.connect() as connection:
        count = connection.execute(text("""
            SELECT COUNT(*) FROM schema_migrations
            WHERE version = :version
        """), {"version": AI_ANALYSIS_RECORDS_MIGRATION}).scalar_one()

    assert count == 1


def test_ai_analysis_migration_rejects_snapshot_hash_mismatch(
    ai_analysis_engine,
):
    insert_valid_ai_analysis_record(ai_analysis_engine)

    with ai_analysis_engine.begin() as connection:
        connection.exec_driver_sql(
            "DROP TRIGGER trg_ai_analysis_records_no_update"
        )
        connection.execute(text("""
            UPDATE ai_analysis_records
            SET evidence_snapshot = '{"incident_id":"tampered","events":[]}'
            WHERE analysis_id = 'analysis-001'
        """))
        connection.exec_driver_sql("""
            CREATE TRIGGER trg_ai_analysis_records_no_update
            BEFORE UPDATE ON ai_analysis_records
            BEGIN
                SELECT RAISE(ABORT, 'AI ANALYSIS RECORDS ARE IMMUTABLE');
            END
        """)

    with pytest.raises(
        RuntimeError,
        match="evidence snapshot hash mismatch",
    ):
        migrate_ai_analysis_records(ai_analysis_engine)

    with ai_analysis_engine.connect() as connection:
        migration_table = connection.execute(text("""
            SELECT 1 FROM sqlite_master
            WHERE type = 'table' AND name = 'schema_migrations'
        """)).first()

    assert migration_table is None
