import sqlite3
import stat

import pytest

from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError

from engine.database.migrations import (
    migrate_detection_id_width,
    migrate_detection_rule_parameters,
    migrate_security_audit_events,
    migrate_security_audit_integrity,
    migrate_event_record_integrity,
    migrate_collector_checkpoint_state,
    EVENT_RECORD_INTEGRITY_MIGRATION,
    SECURITY_AUDIT_EVENTS_MIGRATION,
    SECURITY_AUDIT_INTEGRITY_MIGRATION,
    COLLECTOR_CHECKPOINT_STATE_MIGRATION,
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
        assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600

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



def test_parameter_migration_creates_private_backup_and_preserves_original(
    tmp_path,
):
    database_path = tmp_path / "phylon-parameters-test.db"
    engine = create_engine(f"sqlite:///{database_path}")

    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("""
                CREATE TABLE detection_rule_settings (
                    rule_id VARCHAR(100) PRIMARY KEY,
                    enabled BOOLEAN NOT NULL,
                    updated_at TEXT NOT NULL,
                    updated_by_user_id INTEGER
                )
            """)
            connection.execute(text("""
                INSERT INTO detection_rule_settings (
                    rule_id, enabled, updated_at, updated_by_user_id
                )
                VALUES (
                    'PHY-AUTH-001', 1, '2026-12-11T12:00:00Z', NULL
                )
            """))

        migrate_detection_rule_parameters(engine)

        backup_path = database_path.with_name(
            database_path.name + ".pre_detection_rule_parameters.bak"
        )
        assert backup_path.exists()
        assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600

        with engine.connect() as connection:
            live_columns = {
                row[1]
                for row in connection.exec_driver_sql(
                    "PRAGMA table_info(detection_rule_settings)"
                )
            }
            assert {"threshold", "window_seconds"}.issubset(live_columns)

            live_record = connection.execute(text("""
                SELECT rule_id, enabled, updated_at, updated_by_user_id,
                       threshold, window_seconds
                FROM detection_rule_settings
            """)).one()
            assert live_record == (
                "PHY-AUTH-001", 1, "2026-12-11T12:00:00Z",
                None, None, None,
            )

        backup = sqlite3.connect(
            f"file:{backup_path.resolve()}?mode=ro",
            uri=True,
        )
        try:
            original_columns = {
                row[1]
                for row in backup.execute(
                    "PRAGMA table_info(detection_rule_settings)"
                ).fetchall()
            }
            assert "threshold" not in original_columns
            assert "window_seconds" not in original_columns

            original_record = backup.execute("""
                SELECT rule_id, enabled, updated_at, updated_by_user_id
                FROM detection_rule_settings
            """).fetchone()
            assert original_record == (
                "PHY-AUTH-001", 1, "2026-12-11T12:00:00Z", None
            )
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

    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TABLE security_audit_events (
                id INTEGER NOT NULL PRIMARY KEY,
                actor_user_id VARCHAR(36),
                target_user_id VARCHAR(36),
                action VARCHAR(50) NOT NULL,
                outcome VARCHAR(20) NOT NULL,
                occurred_at VARCHAR(40) NOT NULL,
                details JSON NOT NULL,
                CONSTRAINT ck_security_audit_action
                    CHECK (length(action) > 0),
                CONSTRAINT ck_security_audit_outcome
                    CHECK (outcome IN ('success', 'failure')),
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
        connection.exec_driver_sql("""
            CREATE TRIGGER trg_security_audit_events_no_update
            BEFORE UPDATE ON security_audit_events
            BEGIN
                SELECT RAISE(ABORT, 'Security audit events are immutable');
            END
        """)
        connection.exec_driver_sql("""
            CREATE TRIGGER trg_security_audit_events_no_delete
            BEFORE DELETE ON security_audit_events
            BEGIN
                SELECT RAISE(ABORT, 'Security audit events are immutable');
            END
        """)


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


@pytest.mark.parametrize(
    "index_sql",
    [
        """
        CREATE UNIQUE INDEX ix_security_audit_actor_timeline
        ON security_audit_events (actor_user_id, occurred_at, id)
        """,
        """
        CREATE INDEX ix_security_audit_actor_timeline
        ON security_audit_events (actor_user_id, occurred_at, id)
        WHERE actor_user_id IS NOT NULL
        """,
    ],
    ids=["unique-index", "partial-index"],
)
def test_security_audit_migration_rejects_invalid_index_properties(
    tmp_path,
    index_sql,
):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-invalid-index.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP INDEX ix_security_audit_actor_timeline"
            )
            connection.exec_driver_sql(index_sql)

        with pytest.raises(RuntimeError):
            migrate_security_audit_events(engine)

        with engine.connect() as connection:
            migration_table = connection.exec_driver_sql("""
                SELECT 1 FROM sqlite_master
                WHERE type = 'table'
                AND name = 'schema_migrations'
            """).first()

            assert migration_table is None

    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "missing_constraint",
    ["action", "outcome"],
)
def test_security_audit_migration_rejects_missing_check_constraint(
    tmp_path,
    missing_constraint,
):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-missing-check.db'}"
    )

    try:
        AnalystUser.__table__.create(engine)

        action_check = (
            "CONSTRAINT ck_security_audit_action "
            "CHECK (length(action) > 0),"
            if missing_constraint != "action"
            else ""
        )
        outcome_check = (
            "CONSTRAINT ck_security_audit_outcome "
            "CHECK (outcome IN ('success', 'failure')),"
            if missing_constraint != "outcome"
            else ""
        )

        with engine.begin() as connection:
            connection.exec_driver_sql(f"""
                CREATE TABLE security_audit_events (
                    id INTEGER NOT NULL PRIMARY KEY,
                    actor_user_id VARCHAR(36),
                    target_user_id VARCHAR(36),
                    action VARCHAR(50) NOT NULL,
                    outcome VARCHAR(20) NOT NULL,
                    occurred_at VARCHAR(40) NOT NULL,
                    details JSON NOT NULL,
                    {action_check}
                    {outcome_check}
                    FOREIGN KEY(actor_user_id)
                        REFERENCES analyst_users (user_id)
                        ON DELETE RESTRICT,
                    FOREIGN KEY(target_user_id)
                        REFERENCES analyst_users (user_id)
                        ON DELETE RESTRICT
                )
            """)

            connection.exec_driver_sql("""
                CREATE INDEX ix_security_audit_actor_timeline
                ON security_audit_events
                (actor_user_id, occurred_at, id)
            """)

            connection.exec_driver_sql("""
                CREATE INDEX ix_security_audit_target_timeline
                ON security_audit_events
                (target_user_id, occurred_at, id)
            """)

        with pytest.raises(RuntimeError):
            migrate_security_audit_events(engine)

        with engine.connect() as connection:
            migration_table = connection.exec_driver_sql("""
                SELECT 1 FROM sqlite_master
                WHERE type = 'table'
                AND name = 'schema_migrations'
            """).first()

            assert migration_table is None

    finally:
        engine.dispose()



def test_security_audit_integrity_migration_backfills_and_is_idempotent(
    tmp_path,
):
    database_path = tmp_path / "security-audit-integrity.db"
    engine = create_engine(f"sqlite:///{database_path}")

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            _insert_security_audit_event(connection)

        migrate_security_audit_events(engine)
        migrate_security_audit_integrity(engine)

        backup_path = tmp_path / (
            "security-audit-integrity.db."
            "pre_security_audit_integrity.bak"
        )
        assert backup_path.exists()
        assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600

        with engine.connect() as connection:
            row = connection.execute(text("""
                SELECT previous_integrity_hash, integrity_hash
                FROM security_audit_events
                WHERE id = 1
            """)).one()

            assert row.previous_integrity_hash == "0" * 64
            assert len(row.integrity_hash) == 64

            version_count = connection.execute(text("""
                SELECT COUNT(*) FROM schema_migrations
                WHERE version = :version
            """), {
                "version": SECURITY_AUDIT_INTEGRITY_MIGRATION
            }).scalar_one()

            assert version_count == 1

        migrate_security_audit_integrity(engine)

    finally:
        engine.dispose()



def test_security_audit_integrity_rejects_missing_hash_after_migration(
    tmp_path,
):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-missing-hash.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            _insert_security_audit_event(connection)

        migrate_security_audit_events(engine)
        migrate_security_audit_integrity(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER trg_security_audit_events_no_update"
            )
            connection.exec_driver_sql("""
                UPDATE security_audit_events
                SET integrity_hash = NULL
                WHERE id = 1
            """)
            connection.exec_driver_sql(
                "CREATE TRIGGER trg_security_audit_events_no_update "
                "BEFORE UPDATE ON security_audit_events BEGIN "
                "SELECT RAISE(ABORT, 'Security audit events are immutable'); END"
            )

        with pytest.raises(
            RuntimeError,
            match="incomplete integrity data",
        ):
            migrate_security_audit_integrity(engine)

    finally:
        engine.dispose()



def test_security_audit_integrity_rejects_mixed_hash_data(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-mixed-hash.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            _insert_security_audit_event(connection)
            _insert_security_audit_event(connection)

        migrate_security_audit_events(engine)
        migrate_security_audit_integrity(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER trg_security_audit_events_no_update"
            )
            connection.exec_driver_sql("""
                UPDATE security_audit_events
                SET previous_integrity_hash = NULL,
                    integrity_hash = NULL
                WHERE id = 2
            """)
            connection.exec_driver_sql("""
                DELETE FROM schema_migrations
                WHERE version = '20261216_security_audit_integrity'
            """)
            connection.exec_driver_sql(
                "CREATE TRIGGER trg_security_audit_events_no_update "
                "BEFORE UPDATE ON security_audit_events BEGIN "
                "SELECT RAISE(ABORT, 'Security audit events are immutable'); END"
            )

        with pytest.raises(
            RuntimeError,
            match="missing or mixed integrity data",
        ):
            migrate_security_audit_integrity(engine)

    finally:
        engine.dispose()



def test_security_audit_integrity_rejects_tampered_hash(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-tampered-hash.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            _insert_security_audit_event(connection)

        migrate_security_audit_events(engine)
        migrate_security_audit_integrity(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER trg_security_audit_events_no_update"
            )
            connection.exec_driver_sql("""
                UPDATE security_audit_events
                SET integrity_hash = ?
                WHERE id = 1
            """, ("f" * 64,))
            connection.exec_driver_sql(
                "CREATE TRIGGER trg_security_audit_events_no_update "
                "BEFORE UPDATE ON security_audit_events BEGIN "
                "SELECT RAISE(ABORT, 'Security audit events are immutable'); END"
            )

        with pytest.raises(
            ValueError,
            match="Invalid audit integrity hash",
        ):
            migrate_security_audit_integrity(engine)

    finally:
        engine.dispose()



def test_security_audit_integrity_accepts_existing_valid_chain(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-valid-chain.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            _insert_security_audit_event(connection)
            _insert_security_audit_event(connection)

        migrate_security_audit_events(engine)
        migrate_security_audit_integrity(engine)

        with engine.connect() as connection:
            original_hashes = connection.exec_driver_sql("""
                SELECT previous_integrity_hash, integrity_hash
                FROM security_audit_events
                ORDER BY id
            """).all()

        with engine.begin() as connection:
            connection.exec_driver_sql("""
                DELETE FROM schema_migrations
                WHERE version = '20261216_security_audit_integrity'
            """)

        migrate_security_audit_integrity(engine)

        with engine.connect() as connection:
            verified_hashes = connection.exec_driver_sql("""
                SELECT previous_integrity_hash, integrity_hash
                FROM security_audit_events
                ORDER BY id
            """).all()

            version_count = connection.exec_driver_sql("""
                SELECT COUNT(*) FROM schema_migrations
                WHERE version = '20261216_security_audit_integrity'
            """).scalar_one()

        assert verified_hashes == original_hashes
        assert version_count == 1

    finally:
        engine.dispose()



def test_security_audit_insert_rejects_invalid_predecessor(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-invalid-predecessor.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            _insert_security_audit_event(connection)

        migrate_security_audit_events(engine)
        migrate_security_audit_integrity(engine)

        with pytest.raises(
            IntegrityError,
            match="Invalid security audit predecessor",
        ):
            with engine.begin() as connection:
                connection.exec_driver_sql("""
                    INSERT INTO security_audit_events (
                        id, actor_user_id, target_user_id, action,
                        outcome, occurred_at, details,
                        previous_integrity_hash, integrity_hash
                    )
                    VALUES (
                        2, NULL, NULL, 'test_action', 'success',
                        '2026-12-17T01:00:00Z', '{}', ?, ?
                    )
                """, ("f" * 64, "a" * 64))

    finally:
        engine.dispose()



def test_security_audit_insert_rejects_nonsequential_id(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-invalid-id.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            _insert_security_audit_event(connection)

        migrate_security_audit_events(engine)
        migrate_security_audit_integrity(engine)

        with engine.connect() as connection:
            previous_hash = connection.exec_driver_sql("""
                SELECT integrity_hash
                FROM security_audit_events
                WHERE id = 1
            """).scalar_one()

        with pytest.raises(
            IntegrityError,
            match="Security audit IDs must be sequential",
        ):
            with engine.begin() as connection:
                connection.exec_driver_sql("""
                    INSERT INTO security_audit_events (
                        id, actor_user_id, target_user_id, action,
                        outcome, occurred_at, details,
                        previous_integrity_hash, integrity_hash
                    )
                    VALUES (
                        3, NULL, NULL, 'test_action', 'success',
                        '2026-12-17T01:00:00Z', '{}', ?, ?
                    )
                """, (previous_hash, "a" * 64))

    finally:
        engine.dispose()



def test_security_audit_insert_rejects_malformed_hash(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'security-audit-malformed-hash.db'}"
    )

    try:
        _create_security_audit_schema(engine)

        with engine.begin() as connection:
            _insert_security_audit_event(connection)

        migrate_security_audit_events(engine)
        migrate_security_audit_integrity(engine)

        with engine.connect() as connection:
            previous_hash = connection.exec_driver_sql("""
                SELECT integrity_hash
                FROM security_audit_events
                WHERE id = 1
            """).scalar_one()

        with pytest.raises(
            IntegrityError,
            match="Invalid security audit hash format",
        ):
            with engine.begin() as connection:
                connection.exec_driver_sql("""
                    INSERT INTO security_audit_events (
                        id, actor_user_id, target_user_id, action,
                        outcome, occurred_at, details,
                        previous_integrity_hash, integrity_hash
                    )
                    VALUES (
                        2, NULL, NULL, 'test_action', 'success',
                        '2026-12-17T01:00:00Z', '{}', ?, ?
                    )
                """, (previous_hash, "not-a-valid-hash"))

    finally:
        engine.dispose()


def _create_legacy_event_table(engine, *, valid_hash=True):
    import hashlib

    raw_payload = '{"message":"authentication failed"}'
    content_hash = hashlib.sha256(
        raw_payload.encode("utf-8")
    ).hexdigest()

    if not valid_hash:
        content_hash = "0" * 64

    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TABLE events (
                event_id VARCHAR(255) PRIMARY KEY,
                source_id VARCHAR(255) NOT NULL,
                source_record_id TEXT NOT NULL,
                source_type VARCHAR(100) NOT NULL,
                event_timestamp VARCHAR(40) NOT NULL,
                received_at VARCHAR(40) NOT NULL,
                raw_payload TEXT NOT NULL,
                raw_payload_format VARCHAR(30) NOT NULL,
                normalized_payload JSON NOT NULL,
                content_hash VARCHAR(64) NOT NULL,
                schema_version VARCHAR(20) NOT NULL
            )
        """)

        connection.execute(
            text("""
                INSERT INTO events (
                    event_id, source_id, source_record_id, source_type,
                    event_timestamp, received_at, raw_payload,
                    raw_payload_format, normalized_payload,
                    content_hash, schema_version
                )
                VALUES (
                    :event_id, :source_id, :source_record_id, :source_type,
                    :event_timestamp, :received_at, :raw_payload,
                    :raw_payload_format, :normalized_payload,
                    :content_hash, :schema_version
                )
            """),
            {
                "event_id": "evt-migration-001",
                "source_id": "test-collector",
                "source_record_id": "record-001",
                "source_type": "linux_auth",
                "event_timestamp": "2026-12-12T07:00:00.000000+00:00",
                "received_at": "2026-12-12T07:01:00.000000+00:00",
                "raw_payload": raw_payload,
                "raw_payload_format": "json",
                "normalized_payload": '{"username":"test-user","severity":"high"}',
                "content_hash": content_hash,
                "schema_version": "1.0",
            },
        )


def test_event_integrity_migration_backfills_and_creates_private_backup(
    tmp_path,
):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'legacy_events.db'}"
    )
    _create_legacy_event_table(engine)

    migrate_event_record_integrity(engine)

    with engine.connect() as connection:
        row = connection.execute(text("""
            SELECT record_integrity_hash
            FROM events
            WHERE event_id = 'evt-migration-001'
        """)).scalar_one()

        assert len(row) == 64

        triggers = connection.execute(text("""
            SELECT name FROM sqlite_master
            WHERE type = 'trigger'
            AND name IN (
                'trg_events_no_update',
                'trg_events_no_delete'
            )
        """)).scalars().all()

        assert set(triggers) == {
            "trg_events_no_update",
            "trg_events_no_delete",
        }

        migration = connection.execute(
            text("""
                SELECT version FROM schema_migrations
                WHERE version = :version
            """),
            {"version": EVENT_RECORD_INTEGRITY_MIGRATION},
        ).scalar_one()

        assert migration == EVENT_RECORD_INTEGRITY_MIGRATION

    backup = tmp_path / "legacy_events.db.pre_event_record_integrity.bak"
    assert backup.exists()
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600

    backup_engine = create_engine(f"sqlite:///{backup}")
    with backup_engine.connect() as connection:
        columns = {
            row[1]
            for row in connection.exec_driver_sql(
                'PRAGMA table_info("events")'
            )
        }
        assert "record_integrity_hash" not in columns

    backup_engine.dispose()
    engine.dispose()


def test_event_integrity_migration_is_idempotent(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'idempotent_events.db'}"
    )
    _create_legacy_event_table(engine)

    migrate_event_record_integrity(engine)
    migrate_event_record_integrity(engine)

    with engine.connect() as connection:
        assert connection.execute(text("""
            SELECT COUNT(*) FROM schema_migrations
            WHERE version = :version
        """), {
            "version": EVENT_RECORD_INTEGRITY_MIGRATION,
        }).scalar_one() == 1

        assert connection.execute(text("""
            SELECT COUNT(*) FROM events
            WHERE record_integrity_hash IS NULL
        """)).scalar_one() == 0

    engine.dispose()


def test_event_integrity_migration_rejects_invalid_legacy_content_hash(
    tmp_path,
):
    database = tmp_path / "corrupt_events.db"
    engine = create_engine(f"sqlite:///{database}")
    _create_legacy_event_table(engine, valid_hash=False)

    with pytest.raises(RuntimeError, match="invalid raw-payload hash"):
        migrate_event_record_integrity(engine)

    with engine.connect() as connection:
        columns = {
            row[1]
            for row in connection.exec_driver_sql(
                'PRAGMA table_info("events")'
            )
        }
        assert "record_integrity_hash" not in columns

        assert connection.execute(text("""
            SELECT COUNT(*) FROM sqlite_master
            WHERE type = 'trigger'
            AND name LIKE 'trg_events_no_%'
        """)).scalar_one() == 0

        migration_table_exists = connection.execute(text("""
            SELECT COUNT(*) FROM sqlite_master
            WHERE type = 'table' AND name = 'schema_migrations'
        """)).scalar_one()

        if migration_table_exists:
            assert connection.execute(text("""
                SELECT COUNT(*) FROM schema_migrations
                WHERE version = :version
            """), {
                "version": EVENT_RECORD_INTEGRITY_MIGRATION,
            }).scalar_one() == 0

    # The protective backup should still exist after a failed migration.
    assert (
        tmp_path / "corrupt_events.db.pre_event_record_integrity.bak"
    ).exists()

    engine.dispose()


def test_event_records_are_immutable_after_migration(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'immutable_events.db'}"
    )
    _create_legacy_event_table(engine)

    migrate_event_record_integrity(engine)

    raw_connection = engine.raw_connection()
    connection = raw_connection.driver_connection

    try:
        with pytest.raises(
            sqlite3.IntegrityError,
            match="Event records are immutable",
        ):
            connection.execute("""
                UPDATE events
                SET source_type = 'tampered'
                WHERE event_id = 'evt-migration-001'
            """)

        with pytest.raises(
            sqlite3.IntegrityError,
            match="Event records are immutable",
        ):
            connection.execute("""
                DELETE FROM events
                WHERE event_id = 'evt-migration-001'
            """)
    finally:
        raw_connection.close()
        engine.dispose()


def test_event_integrity_migration_rejects_tampered_trigger(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'tampered_event_trigger.db'}"
    )

    try:
        _create_legacy_event_table(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql("""
                CREATE TRIGGER trg_events_no_update
                BEFORE UPDATE ON events
                BEGIN
                    SELECT 1;
                END
            """)

        with pytest.raises(
            RuntimeError,
            match="Unexpected definition for event trigger",
        ):
            migrate_event_record_integrity(engine)

        with engine.connect() as connection:
            columns = {
                row[1]
                for row in connection.exec_driver_sql(
                    'PRAGMA table_info("events")'
                )
            }
            assert "record_integrity_hash" not in columns

            migration_table = connection.exec_driver_sql("""
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'schema_migrations'
            """).first()
            assert migration_table is None

    finally:
        engine.dispose()


def test_event_integrity_migration_recovers_missing_trigger(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'event_trigger_recovery.db'}"
    )

    try:
        _create_legacy_event_table(engine)
        migrate_event_record_integrity(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER trg_events_no_update"
            )

        migrate_event_record_integrity(engine)

        with engine.connect() as connection:
            trigger_names = {
                row[0]
                for row in connection.exec_driver_sql("""
                    SELECT name FROM sqlite_master
                    WHERE type = 'trigger'
                    AND name IN (
                        'trg_events_no_update',
                        'trg_events_no_delete'
                    )
                """)
            }

            assert trigger_names == {
                "trg_events_no_update",
                "trg_events_no_delete",
            }

            assert connection.execute(text("""
                SELECT COUNT(*) FROM events
                WHERE record_integrity_hash IS NULL
            """)).scalar_one() == 0

    finally:
        engine.dispose()



def test_event_integrity_migration_recovers_missing_delete_trigger(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'event_delete_trigger_recovery.db'}"
    )

    try:
        _create_legacy_event_table(engine)
        migrate_event_record_integrity(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER trg_events_no_delete"
            )

        # The migration has already been recorded; it must still recover.
        migrate_event_record_integrity(engine)

        with engine.connect() as connection:
            trigger_names = {
                row[0]
                for row in connection.exec_driver_sql("""
                    SELECT name FROM sqlite_master
                    WHERE type = 'trigger'
                    AND name IN (
                        'trg_events_no_update',
                        'trg_events_no_delete'
                    )
                """)
            }

            assert trigger_names == {
                "trg_events_no_update",
                "trg_events_no_delete",
            }

            with pytest.raises(
                IntegrityError,
                match="Event records are immutable",
            ):
                connection.exec_driver_sql("""
                    DELETE FROM events
                    WHERE event_id = 'evt-migration-001'
                """)

    finally:
        engine.dispose()

def test_event_integrity_migration_rejects_invalid_stored_hash(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'invalid_stored_event_hash.db'}"
    )

    try:
        _create_legacy_event_table(engine)
        migrate_event_record_integrity(engine)

        # Remove the immutability triggers to simulate privileged tampering.
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER trg_events_no_update"
            )
            connection.exec_driver_sql(
                "DROP TRIGGER trg_events_no_delete"
            )
            connection.exec_driver_sql("""
                UPDATE events
                SET record_integrity_hash = :invalid_hash
                WHERE event_id = :event_id
            """, {
                "invalid_hash": "0" * 64,
                "event_id": "evt-migration-001",
            })

        with pytest.raises(
            RuntimeError,
            match="Stored event record integrity hash is invalid",
        ):
            migrate_event_record_integrity(engine)

        with engine.connect() as connection:
            stored_hash = connection.execute(text("""
                SELECT record_integrity_hash
                FROM events
                WHERE event_id = 'evt-migration-001'
            """)).scalar_one()

            # Failed verification must not modify the tampered evidence.
            assert stored_hash == "0" * 64

    finally:
        engine.dispose()


def _create_legacy_checkpoint_table(engine):
    """Create the checkpoint schema before generic state was introduced."""
    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TABLE collector_checkpoints (
                source_id VARCHAR(255) PRIMARY KEY,
                device_id BIGINT,
                inode BIGINT,
                byte_offset BIGINT NOT NULL DEFAULT 0
                    CHECK (byte_offset >= 0),
                content_fingerprint VARCHAR(64),
                journal_cursor TEXT,
                updated_at DATETIME NOT NULL
            )
        """)
        connection.execute(text("""
            INSERT INTO collector_checkpoints (
                source_id, device_id, inode, byte_offset,
                content_fingerprint, journal_cursor, updated_at
            ) VALUES (
                'legacy-linux-auth', 12, 345, 678,
                'ab', 'journal-cursor-123',
                '2026-12-12T08:00:00Z'
            )
        """))


def test_collector_checkpoint_state_migration_preserves_legacy_data(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'legacy_checkpoint_state.db'}"
    )

    try:
        _create_legacy_checkpoint_table(engine)
        migrate_collector_checkpoint_state(engine)

        with engine.connect() as connection:
            row = connection.execute(text("""
                SELECT source_id, device_id, inode, byte_offset,
                       content_fingerprint, journal_cursor,
                       checkpoint_data, revision
                FROM collector_checkpoints
                WHERE source_id = 'legacy-linux-auth'
            """)).one()

            assert tuple(row[:6]) == (
                "legacy-linux-auth", 12, 345, 678, "ab",
                "journal-cursor-123",
            )
            assert row.checkpoint_data == "{}"
            assert row.revision == 0

            recorded = connection.execute(text("""
                SELECT COUNT(*) FROM schema_migrations
                WHERE version = :version
            """), {
                "version": COLLECTOR_CHECKPOINT_STATE_MIGRATION
            }).scalar_one()
            assert recorded == 1

        # Re-running the migration must be safe.
        migrate_collector_checkpoint_state(engine)

        with engine.connect() as connection:
            assert connection.execute(text(
                "SELECT COUNT(*) FROM collector_checkpoints"
            )).scalar_one() == 1

        # SQLite must enforce the non-negative revision constraint.
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.exec_driver_sql("""
                    UPDATE collector_checkpoints
                    SET revision = -1
                    WHERE source_id = 'legacy-linux-auth'
                """)

    finally:
        engine.dispose()


def test_collector_checkpoint_state_migration_rejects_non_object_json(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'invalid_checkpoint_state.db'}"
    )

    try:
        _create_legacy_checkpoint_table(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql("""
                ALTER TABLE collector_checkpoints
                ADD COLUMN checkpoint_data JSON NOT NULL DEFAULT '{}'
            """)
            connection.exec_driver_sql("""
                UPDATE collector_checkpoints
                SET checkpoint_data = '[]'
                WHERE source_id = 'legacy-linux-auth'
            """)

        with pytest.raises(RuntimeError, match="must be a JSON object"):
            migrate_collector_checkpoint_state(engine)

        with engine.connect() as connection:
            columns = {
                row[1]
                for row in connection.exec_driver_sql(
                    'PRAGMA table_info("collector_checkpoints")'
                )
            }
            assert "revision" not in columns

            migration_table = connection.exec_driver_sql("""
                SELECT 1 FROM sqlite_master
                WHERE type='table' AND name='schema_migrations'
            """).first()
            assert migration_table is None

    finally:
        engine.dispose()


def test_collector_checkpoint_state_migration_rejects_incomplete_legacy_schema(
    tmp_path,
):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'incomplete_checkpoint_schema.db'}"
    )

    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("""
                CREATE TABLE collector_checkpoints (
                    source_id VARCHAR(255) PRIMARY KEY,
                    byte_offset BIGINT NOT NULL DEFAULT 0
                )
            """)

        with pytest.raises(RuntimeError, match="missing required legacy columns"):
            migrate_collector_checkpoint_state(engine)

        with engine.connect() as connection:
            columns = {
                row[1]
                for row in connection.exec_driver_sql(
                    'PRAGMA table_info("collector_checkpoints")'
                )
            }
            assert "checkpoint_data" not in columns
            assert "revision" not in columns

    finally:
        engine.dispose()
