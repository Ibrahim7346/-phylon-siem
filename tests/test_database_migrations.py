import sqlite3

import pytest

from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError

from engine.database.migrations import (
    migrate_detection_id_width,
    migrate_security_audit_events,
    SECURITY_AUDIT_EVENTS_MIGRATION,
)
from engine.database.models import AnalystUser, SecurityAuditEvent


def _create_legacy_database(engine):
    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, record):
        connection.execute("PRAGMA foreign_keys=ON")

    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TABLE incidents (
                incident_id VARCHAR(36) PRIMARY KEY
            )
        """)

        connection.exec_driver_sql("""
            CREATE TABLE events (
                event_id VARCHAR(255) PRIMARY KEY
            )
        """)

        connection.exec_driver_sql("""
            CREATE TABLE detections (
                detection_id VARCHAR(36) NOT NULL,
                rule_id VARCHAR(100) NOT NULL,
                PRIMARY KEY (detection_id)
            )
        """)

        connection.exec_driver_sql("""
            CREATE TABLE incident_detections (
                id INTEGER NOT NULL,
                incident_id VARCHAR(36) NOT NULL,
                detection_id VARCHAR(36) NOT NULL,
                PRIMARY KEY (id),
                CONSTRAINT uq_incident_detection
                    UNIQUE (incident_id, detection_id),
                FOREIGN KEY(incident_id)
                    REFERENCES incidents (incident_id) ON DELETE CASCADE,
                FOREIGN KEY(detection_id)
                    REFERENCES detections (detection_id) ON DELETE CASCADE
            )
        """)

        connection.exec_driver_sql("""
            CREATE TABLE detection_events (
                id INTEGER NOT NULL,
                detection_id VARCHAR(68) NOT NULL,
                event_id VARCHAR(255) NOT NULL,
                PRIMARY KEY (id),
                CONSTRAINT uq_detection_event
                    UNIQUE (detection_id, event_id),
                FOREIGN KEY(detection_id)
                    REFERENCES detections (detection_id) ON DELETE CASCADE,
                FOREIGN KEY(event_id)
                    REFERENCES events (event_id) ON DELETE CASCADE
            )
        """)

        connection.exec_driver_sql("""
            CREATE INDEX ix_detections_rule_id
            ON detections (rule_id)
        """)

        connection.exec_driver_sql("""
            CREATE INDEX ix_incident_detections_detection_id
            ON incident_detections (detection_id)
        """)

        connection.exec_driver_sql("""
            CREATE INDEX ix_detection_events_event_id
            ON detection_events (event_id)
        """)

        connection.execute(text("""
            INSERT INTO incidents (incident_id)
            VALUES ('incident-001')
        """))

        connection.execute(text("""
            INSERT INTO events (event_id)
            VALUES ('event-001')
        """))

        connection.execute(text("""
            INSERT INTO detections (detection_id, rule_id)
            VALUES (
                'd2c9b418-f9c4-48f4-a39d-b89fb19f59f1',
                'PHY-AUTH-001'
            )
        """))

        connection.execute(text("""
            INSERT INTO incident_detections (
                id, incident_id, detection_id
            )
            VALUES (
                1,
                'incident-001',
                'd2c9b418-f9c4-48f4-a39d-b89fb19f59f1'
            )
        """))

        connection.execute(text("""
            INSERT INTO detection_events (
                id, detection_id, event_id
            )
            VALUES (
                1,
                'd2c9b418-f9c4-48f4-a39d-b89fb19f59f1',
                'event-001'
            )
        """))


def test_migration_preserves_data_indexes_and_foreign_keys(tmp_path):
    database_path = tmp_path / "phylon-test.db"
    engine = create_engine(f"sqlite:///{database_path}")

    try:
        _create_legacy_database(engine)

        migrate_detection_id_width(engine)

        with engine.connect() as connection:
            assert connection.exec_driver_sql(
                "PRAGMA table_info(detections)"
            ).all()[0][2] == "VARCHAR(68)"

            association_columns = connection.exec_driver_sql(
                "PRAGMA table_info(incident_detections)"
            ).all()

            detection_column = next(
                row for row in association_columns
                if row[1] == "detection_id"
            )
            assert detection_column[2] == "VARCHAR(68)"

            assert connection.execute(text(
                "SELECT detection_id, rule_id FROM detections"
            )).one() == (
                "d2c9b418-f9c4-48f4-a39d-b89fb19f59f1",
                "PHY-AUTH-001",
            )

            assert connection.execute(text(
                "SELECT incident_id, detection_id "
                "FROM incident_detections"
            )).one() == (
                "incident-001",
                "d2c9b418-f9c4-48f4-a39d-b89fb19f59f1",
            )

            assert connection.execute(text(
                "SELECT detection_id, event_id FROM detection_events"
            )).one() == (
                "d2c9b418-f9c4-48f4-a39d-b89fb19f59f1",
                "event-001",
            )

            indexes = {
                row[1]
                for row in connection.exec_driver_sql(
                    "PRAGMA index_list(detections)"
                )
            }
            assert "ix_detections_rule_id" in indexes

            indexes = {
                row[1]
                for row in connection.exec_driver_sql(
                    "PRAGMA index_list(incident_detections)"
                )
            }
            assert "ix_incident_detections_detection_id" in indexes

            assert connection.exec_driver_sql(
                "PRAGMA foreign_key_check"
            ).all() == []

        backup_path = database_path.with_name(
            database_path.name + ".pre_detection_id_68.bak"
        )
        assert backup_path.exists()

        backup = sqlite3.connect(
            f"file:{backup_path.resolve()}?mode=ro",
            uri=True,
        )
        try:
            original_type = backup.execute(
                "PRAGMA table_info(detections)"
            ).fetchall()[0][2]
            assert original_type == "VARCHAR(36)"

            original_count = backup.execute(
                "SELECT COUNT(*) FROM detections"
            ).fetchone()[0]
            assert original_count == 1
        finally:
            backup.close()

    finally:
        engine.dispose()


def test_migration_is_safe_to_run_twice(tmp_path):
    database_path = tmp_path / "phylon-test.db"
    engine = create_engine(f"sqlite:///{database_path}")

    try:
        _create_legacy_database(engine)

        migrate_detection_id_width(engine)
        migrate_detection_id_width(engine)

        with engine.connect() as connection:
            assert connection.exec_driver_sql(
                "PRAGMA foreign_key_check"
            ).all() == []

            versions = connection.execute(text(
                "SELECT COUNT(*) FROM schema_migrations"
            )).scalar_one()

            assert versions == 1

        backup_path = database_path.with_name(
            database_path.name + ".pre_detection_id_68.bak"
        )
        assert backup_path.exists()

    finally:
        engine.dispose()


def test_migration_rejects_recorded_version_with_legacy_schema(tmp_path):
    database_path = tmp_path / "inconsistent-migration.db"
    engine = create_engine(f"sqlite:///{database_path}")

    try:
        _create_legacy_database(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql("""
                CREATE TABLE schema_migrations (
                    version VARCHAR(100) PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
            """)
            connection.execute(text("""
                INSERT INTO schema_migrations (version, applied_at)
                VALUES (
                    '20261126_detection_id_width_68',
                    '2026-11-26T16:13:22Z'
                )
            """))

        with pytest.raises(RuntimeError, match="Migration history is inconsistent"):
            migrate_detection_id_width(engine)

        backup_path = database_path.with_name(
            database_path.name + ".pre_detection_id_68.bak"
        )
        assert not backup_path.exists()

    finally:
        engine.dispose()



def test_migration_restores_foreign_keys_when_begin_fails(tmp_path):
    database_path = tmp_path / "locked-migration.db"
    engine = create_engine(
        f"sqlite:///{database_path}",
        connect_args={"timeout": 0.1},
        pool_size=1,
        max_overflow=0,
    )

    blocker = None

    try:
        _create_legacy_database(engine)

        blocker = sqlite3.connect(
            str(database_path),
            timeout=0.1,
        )
        blocker.execute("BEGIN IMMEDIATE")

        with pytest.raises(sqlite3.OperationalError, match="locked"):
            migrate_detection_id_width(engine)

        backup_path = database_path.with_name(
            database_path.name + ".pre_detection_id_68.bak"
        )
        assert not backup_path.exists()

        blocker.rollback()
        blocker.close()
        blocker = None

        with engine.connect() as connection:
            foreign_keys = connection.exec_driver_sql(
                "PRAGMA foreign_keys"
            ).scalar_one()

        assert foreign_keys == 1

    finally:
        if blocker is not None:
            blocker.rollback()
            blocker.close()

        engine.dispose()



def _create_security_audit_schema(engine):
    AnalystUser.__table__.create(engine)
    SecurityAuditEvent.__table__.create(engine)


def _insert_security_audit_event(connection):
    connection.exec_driver_sql("""
        INSERT INTO security_audit_events (
            actor_user_id,
            target_user_id,
            action,
            outcome,
            occurred_at,
            details
        )
        VALUES (NULL, NULL, 'login_succeeded', 'success',
                '2026-12-02T18:00:00Z', '{}')
    """)


def test_security_audit_migration_is_idempotent(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        migrate_security_audit_events(engine)
        migrate_security_audit_events(engine)

        with engine.connect() as connection:
            versions = connection.execute(text("""
                SELECT COUNT(*) FROM schema_migrations
                WHERE version = :version
            """), {"version": SECURITY_AUDIT_EVENTS_MIGRATION}).scalar_one()

            assert versions == 1
            assert connection.exec_driver_sql(
                "PRAGMA foreign_key_check"
            ).all() == []

    finally:
        engine.dispose()



def test_security_audit_migration_rejects_misordered_index(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-bad-index.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP INDEX ix_security_audit_actor_timeline"
            )
            connection.exec_driver_sql("""
                CREATE INDEX ix_security_audit_actor_timeline
                ON security_audit_events (actor_user_id, id, occurred_at)
            """)

        with pytest.raises(
            RuntimeError,
            match="Unexpected columns for index",
        ):
            migrate_security_audit_events(engine)

        with engine.connect() as connection:
            migration_table = connection.exec_driver_sql("""
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'schema_migrations'
            """).first()

            assert migration_table is None

    finally:
        engine.dispose()



def test_security_audit_migration_rejects_wrong_column_type(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-bad-column.db'}"
    )

    try:
        AnalystUser.__table__.create(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql("""
                CREATE TABLE security_audit_events (
                    id INTEGER NOT NULL PRIMARY KEY,
                    actor_user_id VARCHAR(36),
                    target_user_id VARCHAR(36),
                    action INTEGER NOT NULL,
                    outcome VARCHAR(20) NOT NULL,
                    occurred_at VARCHAR(40) NOT NULL,
                    details JSON NOT NULL,
                    FOREIGN KEY(actor_user_id)
                        REFERENCES analyst_users(user_id) ON DELETE RESTRICT,
                    FOREIGN KEY(target_user_id)
                        REFERENCES analyst_users(user_id) ON DELETE RESTRICT
                )
            """)
            connection.exec_driver_sql("""
                CREATE INDEX ix_security_audit_actor_timeline
                ON security_audit_events (actor_user_id, occurred_at, id)
            """)
            connection.exec_driver_sql("""
                CREATE INDEX ix_security_audit_target_timeline
                ON security_audit_events (target_user_id, occurred_at, id)
            """)

        with pytest.raises(
            RuntimeError,
            match="Unexpected security_audit_events column definitions",
        ):
            migrate_security_audit_events(engine)

        with engine.connect() as connection:
            migration_table = connection.exec_driver_sql("""
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'schema_migrations'
            """).first()

            assert migration_table is None

    finally:
        engine.dispose()



def test_security_audit_migration_rejects_tampered_trigger(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-bad-trigger.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER trg_security_audit_events_no_update"
            )
            connection.exec_driver_sql("""
                CREATE TRIGGER trg_security_audit_events_no_update
                BEFORE UPDATE ON security_audit_events
                BEGIN
                    SELECT 1;
                END
            """)

        with pytest.raises(
            RuntimeError,
            match="Unexpected definition for trigger",
        ):
            migrate_security_audit_events(engine)

        with engine.connect() as connection:
            migration_table = connection.exec_driver_sql("""
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'schema_migrations'
            """).first()

            assert migration_table is None

    finally:
        engine.dispose()


def test_security_audit_migration_recovers_missing_trigger(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-recovery.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER trg_security_audit_events_no_update"
            )

        migrate_security_audit_events(engine)

        with engine.connect() as connection:
            trigger_names = {
                row[0]
                for row in connection.exec_driver_sql("""
                    SELECT name FROM sqlite_master
                    WHERE type = 'trigger'
                    AND name LIKE 'trg_security_audit_events_no_%'
                """)
            }

            assert trigger_names == {
                "trg_security_audit_events_no_update",
                "trg_security_audit_events_no_delete",
            }

    finally:
        engine.dispose()


def test_security_audit_records_are_immutable(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-immutable.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            _insert_security_audit_event(connection)

        with engine.begin() as connection:
            with pytest.raises(
                IntegrityError,
                match="Security audit events are immutable",
            ):
                connection.exec_driver_sql("""
                    UPDATE security_audit_events
                    SET action = 'analyst_disabled'
                    WHERE id = 1
                """)

        with engine.begin() as connection:
            with pytest.raises(
                IntegrityError,
                match="Security audit events are immutable",
            ):
                connection.exec_driver_sql("""
                    DELETE FROM security_audit_events
                    WHERE id = 1
                """)

    finally:
        engine.dispose()
