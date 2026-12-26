"""Versioned SQLite schema migrations for PHYLON."""

import hashlib
import re
import sqlite3
from pathlib import Path

from sqlalchemy.engine import Engine

from engine.database.integrity import calculate_event_record_integrity_hash
from engine.database.audit_integrity import (
    AUDIT_CHAIN_GENESIS_HASH,
    calculate_security_audit_integrity_hash,
    verify_security_audit_chain,
)


DETECTION_ID_WIDTH_MIGRATION = "20261126_detection_id_width_68"


SECURITY_AUDIT_EVENTS_MIGRATION = "20261202_security_audit_events"
SECURITY_AUDIT_INTEGRITY_MIGRATION = "20261216_security_audit_integrity"


DETECTION_RULE_PARAMETERS_MIGRATION = "20261209_detection_rule_parameters"

EVENT_RECORD_INTEGRITY_MIGRATION = "20261212_event_record_integrity"

COLLECTOR_CHECKPOINT_STATE_MIGRATION = "20261213_collector_checkpoint_state"


def _secure_migration_backup(path: Path) -> None:
    """Restrict migration backup access to its owning user."""
    path.chmod(0o600)


def migrate_security_audit_events(engine: Engine) -> None:
    """Validate and register the append-only security audit schema."""
    legacy_column_definitions = {
        "id": ("INTEGER", 1, 1),
        "actor_user_id": ("VARCHAR(36)", 0, 0),
        "target_user_id": ("VARCHAR(36)", 0, 0),
        "action": ("VARCHAR(50)", 1, 0),
        "outcome": ("VARCHAR(20)", 1, 0),
        "occurred_at": ("VARCHAR(40)", 1, 0),
        "details": ("JSON", 1, 0),
    }
    nullable_integrity_column_definitions = {
        "previous_integrity_hash": ("VARCHAR(64)", 0, 0),
        "integrity_hash": ("VARCHAR(64)", 0, 0),
    }
    nonnullable_integrity_column_definitions = {
        "previous_integrity_hash": ("VARCHAR(64)", 1, 0),
        "integrity_hash": ("VARCHAR(64)", 1, 0),
    }

    required_indexes = {
        "ix_security_audit_actor_timeline",
        "ix_security_audit_target_timeline",
    }

    required_triggers = {
        "trg_security_audit_events_no_update": (
            "CREATE TRIGGER trg_security_audit_events_no_update "
            "BEFORE UPDATE ON security_audit_events "
            "BEGIN SELECT RAISE(ABORT, "
            "'Security audit events are immutable'); END"
        ),
        "trg_security_audit_events_no_delete": (
            "CREATE TRIGGER trg_security_audit_events_no_delete "
            "BEFORE DELETE ON security_audit_events "
            "BEGIN SELECT RAISE(ABORT, "
            "'Security audit events are immutable'); END"
        ),
    }

    raw_connection = engine.raw_connection()
    connection = raw_connection.driver_connection

    try:
        connection.execute("PRAGMA foreign_keys=OFF")

        try:
            connection.execute("BEGIN IMMEDIATE")
        except Exception:
            connection.execute("PRAGMA foreign_keys=ON")
            raise

        try:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(100) PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
            """)

            table_exists = connection.execute(
                """
                SELECT 1 FROM sqlite_master
                WHERE type='table' AND name='security_audit_events'
                """
            ).fetchone()

            if table_exists is None:
                raise RuntimeError(
                    "Security audit migration requires "
                    "security_audit_events to exist."
                )

            actual_column_definitions = {
                row[1]: (row[2].upper(), row[3], row[5])
                for row in connection.execute(
                    'PRAGMA table_info("security_audit_events")'
                )
            }

            legacy_columns = set(legacy_column_definitions)
            integrity_columns = set(nullable_integrity_column_definitions)
            actual_columns = set(actual_column_definitions)

            if actual_columns not in (
                legacy_columns,
                legacy_columns | integrity_columns,
            ):
                raise RuntimeError(
                    "Unexpected security_audit_events columns: "
                    f"{sorted(actual_columns)}"
                )

            valid_column_definitions = [legacy_column_definitions]
            if actual_columns == legacy_columns | integrity_columns:
                valid_column_definitions.extend(
                    (
                        {
                            **legacy_column_definitions,
                            **nullable_integrity_column_definitions,
                        },
                        {
                            **legacy_column_definitions,
                            **nonnullable_integrity_column_definitions,
                        },
                    )
                )

            if actual_column_definitions not in valid_column_definitions:
                raise RuntimeError(
                    "Unexpected security_audit_events column definitions: "
                    f"{actual_column_definitions}"
                )

            foreign_keys = connection.execute(
                'PRAGMA foreign_key_list("security_audit_events")'
            ).fetchall()

            foreign_key_pairs = {
                (row[3], row[2], row[4], row[6].upper())
                for row in foreign_keys
            }

            expected_foreign_keys = {
                (
                    "actor_user_id",
                    "analyst_users",
                    "user_id",
                    "RESTRICT",
                ),
                (
                    "target_user_id",
                    "analyst_users",
                    "user_id",
                    "RESTRICT",
                ),
            }

            if foreign_key_pairs != expected_foreign_keys:
                raise RuntimeError(
                    "Unexpected security audit foreign-key definitions."
                )

            table_definition_row = connection.execute(
                """
                SELECT sql FROM sqlite_master
                WHERE type = 'table'
                AND name = 'security_audit_events'
                """
            ).fetchone()

            if table_definition_row is None:
                raise RuntimeError(
                    "Security audit table definition is missing."
                )

            table_definition = table_definition_row[0]

            normalized_table_sql = " ".join(
                table_definition.upper().split()
            )

            required_check_constraints = (
                "CHECK (LENGTH(ACTION) > 0)",
                "CHECK (OUTCOME IN ('SUCCESS', 'FAILURE'))",
            )

            for constraint in required_check_constraints:
                if constraint not in normalized_table_sql:
                    raise RuntimeError(
                        "Required security audit CHECK constraint "
                        f"is missing or invalid: {constraint}"
                    )

            expected_index_definitions = {
                "ix_security_audit_actor_timeline": (
                    "actor_user_id",
                    "occurred_at",
                    "id",
                ),
                "ix_security_audit_target_timeline": (
                    "target_user_id",
                    "occurred_at",
                    "id",
                ),
            }

            index_rows = connection.execute(
                'PRAGMA index_list("security_audit_events")'
            ).fetchall()

            actual_indexes = {row[1] for row in index_rows}

            if not required_indexes.issubset(actual_indexes):
                raise RuntimeError(
                    "Security audit timeline indexes are incomplete."
                )

            for index_name, expected_columns in (
                expected_index_definitions.items()
            ):
                index_metadata = next(
                    row for row in index_rows if row[1] == index_name
                )

                if index_metadata[2] != 0 or index_metadata[4] != 0:
                    raise RuntimeError(
                        f"Unexpected properties for index {index_name}: "
                        f"unique={index_metadata[2]}, "
                        f"partial={index_metadata[4]}"
                    )

                actual_index_columns = tuple(
                    row[2]
                    for row in connection.execute(
                        f'PRAGMA index_info("{index_name}")'
                    )
                )

                if actual_index_columns != expected_columns:
                    raise RuntimeError(
                        f"Unexpected columns for index {index_name}: "
                        f"{actual_index_columns}"
                    )

            connection.execute("""
                CREATE TRIGGER IF NOT EXISTS
                trg_security_audit_events_no_update
                BEFORE UPDATE ON security_audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'Security audit events are immutable');
                END
            """)

            connection.execute("""
                CREATE TRIGGER IF NOT EXISTS
                trg_security_audit_events_no_delete
                BEFORE DELETE ON security_audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'Security audit events are immutable');
                END
            """)

            for trigger_name, expected_sql in required_triggers.items():
                trigger = connection.execute(
                    """
                    SELECT sql FROM sqlite_master
                    WHERE type='trigger' AND name=?
                    """,
                    (trigger_name,),
                ).fetchone()

                if trigger is None:
                    raise RuntimeError(
                        f"Required security audit trigger is missing: "
                        f"{trigger_name}"
                    )

                normalized_sql = " ".join(trigger[0].upper().split())
                normalized_expected_sql = " ".join(
                    expected_sql.upper().split()
                )

                if normalized_sql != normalized_expected_sql:
                    raise RuntimeError(
                        f"Unexpected definition for trigger: {trigger_name}"
                    )

            connection.execute(
                """
                INSERT OR IGNORE INTO schema_migrations (version, applied_at)
                VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                """,
                (SECURITY_AUDIT_EVENTS_MIGRATION,),
            )

            violations = connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()

            if violations:
                raise RuntimeError(
                    "Database foreign-key integrity check failed: "
                    f"{violations}"
                )

            connection.commit()

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.execute("PRAGMA foreign_keys=ON")

    finally:
        raw_connection.close()



def migrate_security_audit_integrity(engine: Engine) -> None:
    """Backfill, verify, and enforce the security audit hash chain."""
    raw_connection = engine.raw_connection()
    connection = raw_connection.driver_connection
    database_path = engine.url.database

    no_update_trigger = (
        "CREATE TRIGGER trg_security_audit_events_no_update "
        "BEFORE UPDATE ON security_audit_events BEGIN "
        "SELECT RAISE(ABORT, 'Security audit events are immutable'); END"
    )
    no_delete_trigger = (
        "CREATE TRIGGER trg_security_audit_events_no_delete "
        "BEFORE DELETE ON security_audit_events BEGIN "
        "SELECT RAISE(ABORT, 'Security audit events are immutable'); END"
    )
    insert_trigger = """
        CREATE TRIGGER trg_security_audit_events_chain_insert
        BEFORE INSERT ON security_audit_events
        BEGIN
            SELECT CASE
                WHEN NEW.id != COALESCE(
                    (SELECT MAX(id) + 1 FROM security_audit_events), 1
                )
                THEN RAISE(ABORT, 'Security audit IDs must be sequential')
            END;

            SELECT CASE
                WHEN NEW.previous_integrity_hash != COALESCE(
                    (
                        SELECT integrity_hash
                        FROM security_audit_events
                        ORDER BY id DESC LIMIT 1
                    ),
                    '0000000000000000000000000000000000000000000000000000000000000000'
                )
                THEN RAISE(ABORT, 'Invalid security audit predecessor')
            END;

            SELECT CASE
                WHEN NEW.previous_integrity_hash IS NULL
                  OR length(NEW.previous_integrity_hash) != 64
                  OR NEW.previous_integrity_hash GLOB '*[^0-9a-f]*'
                  OR NEW.integrity_hash IS NULL
                  OR length(NEW.integrity_hash) != 64
                  OR NEW.integrity_hash GLOB '*[^0-9a-f]*'
                THEN RAISE(ABORT, 'Invalid security audit hash format')
            END;
        END
    """

    expected_triggers = {
        "trg_security_audit_events_no_update": no_update_trigger,
        "trg_security_audit_events_no_delete": no_delete_trigger,
        "trg_security_audit_events_chain_insert": insert_trigger,
    }

    try:
        connection.execute("BEGIN IMMEDIATE")

        try:
            table_exists = connection.execute("""
                SELECT 1 FROM sqlite_master
                WHERE type='table' AND name='security_audit_events'
            """).fetchone()

            if table_exists is None:
                raise RuntimeError(
                    "Audit integrity migration requires "
                    "security_audit_events."
                )

            connection.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(100) PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
            """)

            recorded = connection.execute(
                "SELECT 1 FROM schema_migrations WHERE version=?",
                (SECURITY_AUDIT_INTEGRITY_MIGRATION,),
            ).fetchone() is not None

            column_rows = connection.execute(
                'PRAGMA table_info("security_audit_events")'
            ).fetchall()
            columns = {row[1]: row for row in column_rows}

            required_columns = {
                "id", "actor_user_id", "target_user_id", "action",
                "outcome", "occurred_at", "details",
            }
            if not required_columns.issubset(columns):
                raise RuntimeError(
                    "Security audit table is missing required columns."
                )

            hash_columns = {"previous_integrity_hash", "integrity_hash"}
            present_hash_columns = hash_columns.intersection(columns)

            if present_hash_columns not in (set(), hash_columns):
                raise RuntimeError(
                    "Security audit hash columns are incomplete."
                )

            if not present_hash_columns:
                if recorded:
                    raise RuntimeError(
                        "Audit integrity migration is recorded, "
                        "but its hash columns are missing."
                    )

                if database_path not in (None, "", ":memory:"):
                    source_path = Path(database_path).resolve()
                    backup_path = source_path.with_name(
                        source_path.name + ".pre_security_audit_integrity.bak"
                    )
                    if backup_path.exists():
                        raise FileExistsError(
                            f"Migration backup already exists: {backup_path}. "
                            "Refusing to overwrite it."
                        )

                    source_db = sqlite3.connect(str(source_path))
                    destination = None
                    try:
                        destination = sqlite3.connect(str(backup_path))
                        source_db.backup(destination)
                    except Exception:
                        if destination is not None:
                            destination.close()
                        backup_path.unlink(missing_ok=True)
                        raise
                    finally:
                        source_db.close()
                        if destination is not None:
                            destination.close()

                    _secure_migration_backup(backup_path)

                connection.execute("""
                    ALTER TABLE security_audit_events
                    ADD COLUMN previous_integrity_hash VARCHAR(64)
                """)
                connection.execute("""
                    ALTER TABLE security_audit_events
                    ADD COLUMN integrity_hash VARCHAR(64)
                """)

            else:
                hash_nullability = set()
                for name in hash_columns:
                    row = columns[name]
                    if row[2].upper() != "VARCHAR(64)" or row[5] != 0:
                        raise RuntimeError(
                            f"Unexpected security audit column: {name}"
                        )
                    hash_nullability.add(row[3])

                if len(hash_nullability) != 1:
                    raise RuntimeError(
                        "Security audit hash columns have inconsistent nullability."
                    )

            existing_triggers = {
                row[0]: row[1]
                for row in connection.execute("""
                    SELECT name, sql FROM sqlite_master
                    WHERE type='trigger'
                    AND name IN (
                        'trg_security_audit_events_no_update',
                        'trg_security_audit_events_no_delete',
                        'trg_security_audit_events_chain_insert'
                    )
                """)
            }

            for name, actual_sql in existing_triggers.items():
                if name == "trg_security_audit_events_chain_insert":
                    expected_sql = insert_trigger
                else:
                    expected_sql = expected_triggers[name]

                if " ".join(actual_sql.upper().split()) != (
                    " ".join(expected_sql.upper().split())
                ):
                    raise RuntimeError(
                        f"Unexpected security audit trigger: {name}"
                    )

            if "trg_security_audit_events_no_update" not in existing_triggers:
                raise RuntimeError(
                    "Security audit update-protection trigger is missing."
                )
            if "trg_security_audit_events_no_delete" not in existing_triggers:
                raise RuntimeError(
                    "Security audit delete-protection trigger is missing."
                )

            connection.execute(
                "DROP TRIGGER trg_security_audit_events_no_update"
            )

            rows = connection.execute("""
                SELECT id, actor_user_id, target_user_id, action, outcome,
                       occurred_at, details, previous_integrity_hash,
                       integrity_hash
                FROM security_audit_events
                ORDER BY id
            """).fetchall()

            hash_states = [
                (row[7] is None, row[8] is None)
                for row in rows
            ]

            if any(previous_missing != hash_missing
                   for previous_missing, hash_missing in hash_states):
                raise RuntimeError(
                    "Security audit records contain incomplete integrity data."
                )

            unhashed_rows = [
                previous_missing and hash_missing
                for previous_missing, hash_missing in hash_states
            ]

            if any(unhashed_rows):
                if recorded or not all(unhashed_rows):
                    raise RuntimeError(
                        "Security audit chain contains missing or mixed integrity data."
                    )

            previous_hash = AUDIT_CHAIN_GENESIS_HASH
            verified_records = []

            from types import SimpleNamespace

            for row in rows:
                (
                    audit_id, actor_user_id, target_user_id, action,
                    outcome, occurred_at, details, stored_previous,
                    stored_hash,
                ) = row

                if stored_previous is None and stored_hash is None:
                    expected_hash = calculate_security_audit_integrity_hash(
                        audit_id=audit_id,
                        actor_user_id=actor_user_id,
                        target_user_id=target_user_id,
                        action=action,
                        outcome=outcome,
                        occurred_at=occurred_at,
                        details=details,
                        previous_integrity_hash=previous_hash,
                    )
                    connection.execute("""
                        UPDATE security_audit_events
                        SET previous_integrity_hash=?, integrity_hash=?
                        WHERE id=?
                    """, (previous_hash, expected_hash, audit_id))
                    stored_previous = previous_hash
                    stored_hash = expected_hash

                elif stored_previous is None or stored_hash is None:
                    raise RuntimeError(
                        f"Audit record {audit_id} has incomplete integrity data."
                    )

                verified_records.append(SimpleNamespace(
                    id=audit_id,
                    actor_user_id=actor_user_id,
                    target_user_id=target_user_id,
                    action=action,
                    outcome=outcome,
                    occurred_at=occurred_at,
                    details=details,
                    previous_integrity_hash=stored_previous,
                    integrity_hash=stored_hash,
                ))
                previous_hash = stored_hash

            verify_security_audit_chain(verified_records)

            connection.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS
                ux_security_audit_previous_integrity_hash
                ON security_audit_events(previous_integrity_hash)
            """)

            connection.execute(
                "CREATE TRIGGER IF NOT EXISTS "
                "trg_security_audit_events_no_update "
                "BEFORE UPDATE ON security_audit_events BEGIN "
                "SELECT RAISE(ABORT, 'Security audit events are immutable'); END"
            )
            connection.execute(
                "CREATE TRIGGER IF NOT EXISTS "
                "trg_security_audit_events_no_delete "
                "BEFORE DELETE ON security_audit_events BEGIN "
                "SELECT RAISE(ABORT, 'Security audit events are immutable'); END"
            )
            connection.execute(
                insert_trigger.replace(
                    "CREATE TRIGGER ",
                    "CREATE TRIGGER IF NOT EXISTS ",
                    1,
                )
            )

            for name, expected_sql in expected_triggers.items():
                actual = connection.execute(
                    "SELECT sql FROM sqlite_master "
                    "WHERE type='trigger' AND name=?",
                    (name,),
                ).fetchone()
                if actual is None or " ".join(actual[0].upper().split()) != (
                    " ".join(expected_sql.upper().split())
                ):
                    raise RuntimeError(
                        f"Missing or invalid security audit trigger: {name}"
                    )

            index = connection.execute("""
                PRAGMA index_list("security_audit_events")
            """).fetchall()
            index_row = next(
                (row for row in index
                 if row[1] == "ux_security_audit_previous_integrity_hash"),
                None,
            )
            if index_row is None or index_row[2] != 1 or index_row[4] != 0:
                raise RuntimeError(
                    "Security audit predecessor index is missing or invalid."
                )

            index_columns = tuple(
                row[2] for row in connection.execute(
                    'PRAGMA index_info("ux_security_audit_previous_integrity_hash")'
                )
            )
            if index_columns != ("previous_integrity_hash",):
                raise RuntimeError(
                    "Security audit predecessor index has invalid columns."
                )

            connection.execute("""
                INSERT OR IGNORE INTO schema_migrations (version, applied_at)
                VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            """, (SECURITY_AUDIT_INTEGRITY_MIGRATION,))

            connection.commit()

        except Exception:
            connection.rollback()
            raise

    finally:
        raw_connection.close()


def _table_sql(connection: sqlite3.Connection, table: str) -> str:
    row = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone()

    if row is None or row[0] is None:
        raise RuntimeError(f"Required table is missing: {table}")

    return row[0]


def _column_names(
    connection: sqlite3.Connection,
    table: str,
) -> list[str]:
    return [
        row[1]
        for row in connection.execute(
            f'PRAGMA table_info("{table}")'
        )
    ]


def _column_type(
    connection: sqlite3.Connection,
    table: str,
    column: str,
) -> str:
    for row in connection.execute(
        f'PRAGMA table_info("{table}")'
    ):
        if row[1] == column:
            return row[2].upper()

    raise RuntimeError(f"Missing column {table}.{column}")


def _backup_database(database_path: str) -> Path:
    source = Path(database_path).resolve()
    backup = source.with_name(
        source.name + ".pre_detection_id_68.bak"
    )

    if backup.exists():
        raise FileExistsError(
            f"Migration backup already exists: {backup}. "
            "Refusing to overwrite it."
        )

    source_connection = sqlite3.connect(str(source))
    destination = None

    try:
        destination = sqlite3.connect(str(backup))
        source_connection.backup(destination)
    except Exception:
        if destination is not None:
            destination.close()
        backup.unlink(missing_ok=True)
        raise
    else:
        destination.close()
        _secure_migration_backup(backup)
    finally:
        source_connection.close()

    return backup


def migrate_detection_id_width(engine: Engine) -> None:
    """Align legacy detection ID columns with the ORM's VARCHAR(68)."""

    raw_connection = engine.raw_connection()
    connection = raw_connection.driver_connection

    try:
        detection_type = _column_type(
            connection, "detections", "detection_id"
        )
        association_type = _column_type(
            connection, "incident_detections", "detection_id"
        )

        if detection_type not in {"VARCHAR(36)", "VARCHAR(68)"}:
            raise RuntimeError(
                f"Unexpected detections.detection_id type: "
                f"{detection_type}"
            )

        if association_type not in {"VARCHAR(36)", "VARCHAR(68)"}:
            raise RuntimeError(
                f"Unexpected incident_detections.detection_id type: "
                f"{association_type}"
            )

        pending = (
            detection_type != "VARCHAR(68)"
            or association_type != "VARCHAR(68)"
        )

        migration_table_exists = connection.execute(
            """
            SELECT 1 FROM sqlite_master
            WHERE type='table' AND name='schema_migrations'
            """
        ).fetchone()

        already_applied = False

        if migration_table_exists:
            already_applied = connection.execute(
                "SELECT 1 FROM schema_migrations WHERE version=?",
                (DETECTION_ID_WIDTH_MIGRATION,),
            ).fetchone() is not None

        if already_applied and pending:
            raise RuntimeError(
                "Migration history is inconsistent: "
                f"{DETECTION_ID_WIDTH_MIGRATION} is recorded, "
                "but detection ID columns still use the legacy schema."
            )

        database_path = engine.url.database

        connection.execute("PRAGMA foreign_keys=OFF")

        try:
            connection.execute("BEGIN IMMEDIATE")
        except Exception:
            connection.execute("PRAGMA foreign_keys=ON")
            raise

        try:
            if pending and not already_applied and database_path not in (
                None, "", ":memory:"
            ):
                backup = _backup_database(database_path)
                print(f"PHYLON database backup created: {backup}")

            connection.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(100) PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
            """)

            already_applied = connection.execute(
                "SELECT 1 FROM schema_migrations WHERE version=?",
                (DETECTION_ID_WIDTH_MIGRATION,),
            ).fetchone()

            if not already_applied:
                if pending:
                    tables = (
                        ("detections", "detections__migration"),
                        (
                            "incident_detections",
                            "incident_detections__migration",
                        ),
                    )

                    saved_indexes = {}

                    for table, _ in tables:
                        saved_indexes[table] = [
                            row[0]
                            for row in connection.execute(
                                """
                                SELECT sql
                                FROM sqlite_master
                                WHERE type='index'
                                  AND tbl_name=?
                                  AND sql IS NOT NULL
                                """,
                                (table,),
                            )
                        ]

                    for table, temporary in tables:
                        original_sql = _table_sql(connection, table)

                        updated_sql = re.sub(
                            rf"(?i)^CREATE TABLE\s+{table}\b",
                            f"CREATE TABLE {temporary}",
                            original_sql,
                            count=1,
                        )

                        updated_sql, replacements = re.subn(
                            r"(?i)(\bdetection_id\s+)VARCHAR\s*\(\s*36\s*\)",
                            r"\1VARCHAR(68)",
                            updated_sql,
                            count=1,
                        )

                        if replacements != (
                            1 if (
                                table == "detections"
                                and detection_type == "VARCHAR(36)"
                            ) or (
                                table == "incident_detections"
                                and association_type == "VARCHAR(36)"
                            ) else 0
                        ):
                            raise RuntimeError(
                                f"Could not safely transform {table} DDL"
                            )

                        connection.execute(updated_sql)

                        columns = _column_names(connection, table)
                        column_list = ", ".join(
                            f'"{column}"' for column in columns
                        )

                        connection.execute(
                            f"""
                            INSERT INTO "{temporary}" ({column_list})
                            SELECT {column_list} FROM "{table}"
                            """
                        )

                    # Drop children before the referenced parent.
                    connection.execute(
                        "DROP TABLE incident_detections"
                    )
                    connection.execute("DROP TABLE detections")

                    connection.execute(
                        """
                        ALTER TABLE detections__migration
                        RENAME TO detections
                        """
                    )
                    connection.execute(
                        """
                        ALTER TABLE incident_detections__migration
                        RENAME TO incident_detections
                        """
                    )

                    for table in (
                        "detections",
                        "incident_detections",
                    ):
                        for index_sql in saved_indexes[table]:
                            connection.execute(index_sql)

                    violations = connection.execute(
                        "PRAGMA foreign_key_check"
                    ).fetchall()

                    if violations:
                        raise RuntimeError(
                            "Foreign-key violations detected during "
                            f"migration: {violations}"
                        )

                connection.execute(
                    """
                    INSERT INTO schema_migrations (version, applied_at)
                    VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                    """,
                    (DETECTION_ID_WIDTH_MIGRATION,),
                )

            connection.commit()

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.execute("PRAGMA foreign_keys=ON")

        violations = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if violations:
            raise RuntimeError(
                f"Database foreign-key integrity check failed: {violations}"
            )

    finally:
        raw_connection.close()


def migrate_detection_rule_parameters(engine: Engine) -> None:
    """Add nullable threshold and time-window overrides to detection rules."""
    raw_connection = engine.raw_connection()
    connection = raw_connection.driver_connection

    database_path = engine.url.database
    backup_path = None

    try:
        connection.execute("BEGIN IMMEDIATE")

        try:
            table_exists = connection.execute(
                """
                SELECT 1 FROM sqlite_master
                WHERE type='table' AND name='detection_rule_settings'
                """
            ).fetchone()

            if table_exists is None:
                raise RuntimeError(
                    "Detection rule parameter migration requires "
                    "detection_rule_settings to exist."
                )

            columns = set(
                _column_names(connection, "detection_rule_settings")
            )
            required_columns = {
                "rule_id",
                "enabled",
                "updated_at",
                "updated_by_user_id",
            }

            if not required_columns.issubset(columns):
                raise RuntimeError(
                    "Unexpected detection_rule_settings schema: "
                    f"{sorted(columns)}"
                )

            parameter_columns = {"threshold", "window_seconds"}
            present_parameters = parameter_columns.intersection(columns)

            if present_parameters and present_parameters != parameter_columns:
                raise RuntimeError(
                    "Partially applied detection rule parameter schema."
                )

            connection.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(100) PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
            """)

            recorded = connection.execute(
                "SELECT 1 FROM schema_migrations WHERE version=?",
                (DETECTION_RULE_PARAMETERS_MIGRATION,),
            ).fetchone() is not None

            parameters_present = present_parameters == parameter_columns

            if recorded and not parameters_present:
                raise RuntimeError(
                    "Migration history is inconsistent: "
                    f"{DETECTION_RULE_PARAMETERS_MIGRATION} is recorded, "
                    "but parameter columns are missing."
                )

            if not parameters_present:
                if database_path not in (None, "", ":memory:"):
                    source = Path(database_path).resolve()
                    backup_path = source.with_name(
                        source.name + ".pre_detection_rule_parameters.bak"
                    )

                    if backup_path.exists():
                        raise FileExistsError(
                            f"Migration backup already exists: {backup_path}. "
                            "Refusing to overwrite it."
                        )

                    source_connection = sqlite3.connect(str(source))
                    destination = None

                    try:
                        destination = sqlite3.connect(str(backup_path))
                        source_connection.backup(destination)
                    except Exception:
                        if destination is not None:
                            destination.close()
                        backup_path.unlink(missing_ok=True)
                        raise
                    finally:
                        source_connection.close()

                    if destination is not None:
                        destination.close()

                    _secure_migration_backup(backup_path)
                    print(
                        "PHYLON database backup created: "
                        f"{backup_path}"
                    )

                connection.execute(
                    """
                    ALTER TABLE detection_rule_settings
                    ADD COLUMN threshold INTEGER
                    """
                )
                connection.execute(
                    """
                    ALTER TABLE detection_rule_settings
                    ADD COLUMN window_seconds INTEGER
                    """
                )

            if not recorded:
                connection.execute(
                    """
                    INSERT INTO schema_migrations (version, applied_at)
                    VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                    """,
                    (DETECTION_RULE_PARAMETERS_MIGRATION,),
                )

            connection.commit()

        except Exception:
            connection.rollback()
            raise

    finally:
        raw_connection.close()


def migrate_event_record_integrity(engine: Engine) -> None:
    """Backfill and enforce canonical integrity hashes for stored events."""
    required_types = {
        "event_id": "VARCHAR(255)",
        "source_id": "VARCHAR(255)",
        "source_record_id": "TEXT",
        "source_type": "VARCHAR(100)",
        "event_timestamp": "VARCHAR(40)",
        "received_at": "VARCHAR(40)",
        "raw_payload": "TEXT",
        "raw_payload_format": "VARCHAR(30)",
        "normalized_payload": "JSON",
        "content_hash": "VARCHAR(64)",
        "schema_version": "VARCHAR(20)",
    }

    trigger_definitions = {
        "trg_events_no_update": (
            "CREATE TRIGGER trg_events_no_update "
            "BEFORE UPDATE ON events BEGIN "
            "SELECT RAISE(ABORT, 'Event records are immutable'); END"
        ),
        "trg_events_no_delete": (
            "CREATE TRIGGER trg_events_no_delete "
            "BEFORE DELETE ON events BEGIN "
            "SELECT RAISE(ABORT, 'Event records are immutable'); END"
        ),
    }

    raw_connection = engine.raw_connection()
    connection = raw_connection.driver_connection

    database_path = engine.url.database
    backup_path = None

    try:
        connection.execute("BEGIN IMMEDIATE")

        try:
            table_exists = connection.execute("""
                SELECT 1 FROM sqlite_master
                WHERE type='table' AND name='events'
            """).fetchone()

            if table_exists is None:
                raise RuntimeError(
                    "Event integrity migration requires the events table."
                )

            column_rows = connection.execute(
                'PRAGMA table_info("events")'
            ).fetchall()

            actual_columns = {row[1] for row in column_rows}
            legacy_columns = set(required_types)
            integrity_column = "record_integrity_hash"

            if actual_columns not in (
                legacy_columns,
                legacy_columns | {integrity_column},
            ):
                raise RuntimeError(
                    "Unexpected events table columns: "
                    f"{sorted(actual_columns)}"
                )

            actual_types = {row[1]: row[2].upper() for row in column_rows}

            if any(
                actual_types.get(name) != expected
                for name, expected in required_types.items()
            ):
                raise RuntimeError(
                    f"Unexpected events column types: {actual_types}"
                )

            has_integrity_column = integrity_column in actual_columns

            if has_integrity_column:
                integrity_metadata = next(
                    row for row in column_rows
                    if row[1] == integrity_column
                )
                if (
                    integrity_metadata[2].upper() != "VARCHAR(64)"
                    or integrity_metadata[3] != 0
                    or integrity_metadata[5] != 0
                ):
                    raise RuntimeError(
                        "Unexpected events.record_integrity_hash definition."
                    )

            connection.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(100) PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
            """)

            recorded = connection.execute(
                "SELECT 1 FROM schema_migrations WHERE version=?",
                (EVENT_RECORD_INTEGRITY_MIGRATION,),
            ).fetchone() is not None

            trigger_rows = {
                row[0]: row[1]
                for row in connection.execute("""
                    SELECT name, sql FROM sqlite_master
                    WHERE type='trigger'
                    AND name IN (
                        'trg_events_no_update',
                        'trg_events_no_delete'
                    )
                """)
            }

            for name, actual_sql in trigger_rows.items():
                expected_sql = trigger_definitions[name]
                if " ".join(actual_sql.upper().split()) != (
                    " ".join(expected_sql.upper().split())
                ):
                    raise RuntimeError(
                        f"Unexpected definition for event trigger: {name}"
                    )

            event_rows = connection.execute("""
                SELECT event_id, source_id, source_record_id, source_type,
                       event_timestamp, received_at, raw_payload,
                       raw_payload_format, normalized_payload, content_hash,
                       schema_version, record_integrity_hash
                FROM events
            """).fetchall() if has_integrity_column else []

            if recorded and not has_integrity_column:
                raise RuntimeError(
                    "Event integrity migration is recorded, "
                    "but its column is missing."
                )

            if not has_integrity_column:
                if trigger_rows:
                    raise RuntimeError(
                        "Event immutability triggers exist before "
                        "integrity hashes have been migrated."
                    )

                if database_path not in (None, "", ":memory:"):
                    source_path = Path(database_path).resolve()
                    backup_path = source_path.with_name(
                        source_path.name + ".pre_event_record_integrity.bak"
                    )

                    if backup_path.exists():
                        raise FileExistsError(
                            f"Migration backup already exists: {backup_path}. "
                            "Refusing to overwrite it."
                        )

                    source_db = sqlite3.connect(str(source_path))
                    destination = None
                    try:
                        destination = sqlite3.connect(str(backup_path))
                        source_db.backup(destination)
                    except Exception:
                        if destination is not None:
                            destination.close()
                        backup_path.unlink(missing_ok=True)
                        raise
                    finally:
                        source_db.close()
                        if destination is not None:
                            destination.close()

                    _secure_migration_backup(backup_path)
                    print(
                        "PHYLON database backup created: "
                        f"{backup_path}"
                    )

                connection.execute("""
                    ALTER TABLE events
                    ADD COLUMN record_integrity_hash VARCHAR(64)
                """)

                event_rows = connection.execute("""
                    SELECT event_id, source_id, source_record_id, source_type,
                           event_timestamp, received_at, raw_payload,
                           raw_payload_format, normalized_payload, content_hash,
                           schema_version, record_integrity_hash
                    FROM events
                """).fetchall()

            for row in event_rows:
                (
                    event_id,
                    source_id,
                    source_record_id,
                    source_type,
                    event_timestamp,
                    received_at,
                    raw_payload,
                    raw_payload_format,
                    normalized_payload,
                    content_hash,
                    schema_version,
                    stored_integrity_hash,
                ) = row

                expected_content_hash = hashlib.sha256(
                    raw_payload.encode("utf-8")
                ).hexdigest()

                if content_hash != expected_content_hash:
                    raise RuntimeError(
                        "Cannot migrate event with invalid raw-payload hash: "
                        f"{event_id}"
                    )

                expected_integrity_hash = (
                    calculate_event_record_integrity_hash(
                        event_id=event_id,
                        source_id=source_id,
                        source_record_id=source_record_id,
                        source_type=source_type,
                        event_timestamp=event_timestamp,
                        received_at=received_at,
                        raw_payload=raw_payload,
                        raw_payload_format=raw_payload_format,
                        normalized_payload=normalized_payload,
                        content_hash=content_hash,
                        schema_version=schema_version,
                    )
                )

                if stored_integrity_hash is None:
                    if trigger_rows:
                        raise RuntimeError(
                            "Cannot backfill an event while immutability "
                            "triggers are already installed."
                        )

                    connection.execute(
                        """
                        UPDATE events
                        SET record_integrity_hash = ?
                        WHERE event_id = ?
                        """,
                        (expected_integrity_hash, event_id),
                    )
                elif stored_integrity_hash != expected_integrity_hash:
                    raise RuntimeError(
                        "Stored event record integrity hash is invalid: "
                        f"{event_id}"
                    )

            for name, expected_sql in trigger_definitions.items():
                connection.execute(
                    f"""
                    CREATE TRIGGER IF NOT EXISTS {name}
                    {expected_sql.split(name, 1)[1]}
                    """
                )

                trigger = connection.execute(
                    "SELECT sql FROM sqlite_master "
                    "WHERE type='trigger' AND name=?",
                    (name,),
                ).fetchone()

                if (
                    trigger is None
                    or " ".join(trigger[0].upper().split())
                    != " ".join(expected_sql.upper().split())
                ):
                    raise RuntimeError(
                        f"Missing or invalid event trigger: {name}"
                    )

            connection.execute(
                """
                INSERT OR IGNORE INTO schema_migrations (version, applied_at)
                VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                """,
                (EVENT_RECORD_INTEGRITY_MIGRATION,),
            )

            connection.commit()

        except Exception:
            connection.rollback()
            raise

    finally:
        raw_connection.close()


def migrate_collector_checkpoint_state(engine: Engine) -> None:
    """Add generic JSON state and revision-based concurrency to checkpoints."""
    raw_connection = engine.raw_connection()
    connection = raw_connection.driver_connection

    try:
        connection.execute("BEGIN IMMEDIATE")

        try:
            table_exists = connection.execute("""
                SELECT 1 FROM sqlite_master
                WHERE type='table' AND name='collector_checkpoints'
            """).fetchone()

            if table_exists is None:
                raise RuntimeError(
                    "Checkpoint state migration requires "
                    "collector_checkpoints to exist."
                )

            connection.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(100) PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
            """)

            columns = {
                row[1]: row
                for row in connection.execute(
                    'PRAGMA table_info("collector_checkpoints")'
                ).fetchall()
            }

            required_legacy = {
                "source_id",
                "device_id",
                "inode",
                "byte_offset",
                "content_fingerprint",
                "journal_cursor",
                "updated_at",
            }

            missing_legacy = required_legacy - columns.keys()
            if missing_legacy:
                raise RuntimeError(
                    "Checkpoint table is missing required legacy columns: "
                    f"{sorted(missing_legacy)}"
                )

            recorded = connection.execute(
                "SELECT 1 FROM schema_migrations WHERE version=?",
                (COLLECTOR_CHECKPOINT_STATE_MIGRATION,),
            ).fetchone() is not None

            additions = {
                "checkpoint_data": (
                    "ALTER TABLE collector_checkpoints "
                    "ADD COLUMN checkpoint_data JSON "
                    "NOT NULL DEFAULT '{}'"
                ),
                "revision": (
                    "ALTER TABLE collector_checkpoints "
                    "ADD COLUMN revision INTEGER NOT NULL DEFAULT 0 "
                    "CHECK (revision >= 0)"
                ),
            }

            for name, statement in additions.items():
                if name not in columns:
                    if recorded:
                        raise RuntimeError(
                            "Checkpoint state migration is recorded, "
                            f"but {name} is missing."
                        )
                    connection.execute(statement)

            columns = {
                row[1]: row
                for row in connection.execute(
                    'PRAGMA table_info("collector_checkpoints")'
                ).fetchall()
            }

            data_column = columns["checkpoint_data"]
            revision_column = columns["revision"]

            if (
                data_column[2].upper() != "JSON"
                or data_column[3] != 1
                or data_column[4] != "'{}'"
                or revision_column[2].upper() != "INTEGER"
                or revision_column[3] != 1
                or str(revision_column[4]) != "0"
            ):
                raise RuntimeError(
                    "Unexpected collector checkpoint state column definitions."
                )

            table_sql = connection.execute(
                "SELECT sql FROM sqlite_master "
                "WHERE type='table' AND name='collector_checkpoints'"
            ).fetchone()[0].upper()

            if "CHECK (REVISION >= 0)" not in " ".join(table_sql.split()):
                raise RuntimeError(
                    "Collector checkpoint revision constraint is missing."
                )

            rows = connection.execute("""
                SELECT source_id, checkpoint_data, revision
                FROM collector_checkpoints
            """).fetchall()

            import json

            for source_id, checkpoint_data, revision in rows:
                try:
                    decoded = json.loads(checkpoint_data)
                except (TypeError, ValueError):
                    raise RuntimeError(
                        "Invalid checkpoint JSON state for source: "
                        f"{source_id}"
                    ) from None

                if not isinstance(decoded, dict):
                    raise RuntimeError(
                        "Checkpoint state must be a JSON object for source: "
                        f"{source_id}"
                    )

                if not isinstance(revision, int) or revision < 0:
                    raise RuntimeError(
                        "Invalid checkpoint revision for source: "
                        f"{source_id}"
                    )

            connection.execute(
                """
                INSERT OR IGNORE INTO schema_migrations (version, applied_at)
                VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                """,
                (COLLECTOR_CHECKPOINT_STATE_MIGRATION,),
            )

            connection.commit()

        except Exception:
            connection.rollback()
            raise

    finally:
        raw_connection.close()


CONNECTOR_REGISTRY_MIGRATION = "20261214_connector_registry"


def migrate_connector_registry(engine: Engine) -> None:
    """Validate and register the connector registry schema."""
    import json

    required_columns = {
        "connector_id",
        "name",
        "connector_type",
        "enabled",
        "configuration",
        "created_at",
        "updated_at",
        "created_by_user_id",
    }

    expected_column_definitions = {
        "connector_id": ("VARCHAR(36)", 1, 1),
        "name": ("VARCHAR(100)", 1, 0),
        "connector_type": ("VARCHAR(64)", 1, 0),
        "enabled": ("BOOLEAN", 1, 0),
        "configuration": ("JSON", 1, 0),
        "created_at": ("VARCHAR(40)", 1, 0),
        "updated_at": ("VARCHAR(40)", 1, 0),
        "created_by_user_id": ("VARCHAR(36)", 1, 0),
    }

    raw_connection = engine.raw_connection()
    connection = raw_connection.driver_connection

    try:
        connection.execute("BEGIN IMMEDIATE")

        try:
            table_exists = connection.execute("""
                SELECT 1 FROM sqlite_master
                WHERE type='table' AND name='connector_registry'
            """).fetchone()

            if table_exists is None:
                raise RuntimeError(
                    "Connector registry migration requires "
                    "connector_registry to exist."
                )

            connection.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(100) PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
            """)

            actual_columns = {
                row[1]: (row[2].upper(), row[3], row[5])
                for row in connection.execute(
                    'PRAGMA table_info("connector_registry")'
                ).fetchall()
            }

            if set(actual_columns) != required_columns:
                raise RuntimeError(
                    "Unexpected connector_registry columns: "
                    f"{sorted(actual_columns)}"
                )

            if actual_columns != expected_column_definitions:
                raise RuntimeError(
                    "Unexpected connector_registry column definitions: "
                    f"{actual_columns}"
                )

            foreign_keys = connection.execute(
                'PRAGMA foreign_key_list("connector_registry")'
            ).fetchall()

            actual_foreign_keys = {
                (row[3], row[2], row[4], row[6].upper())
                for row in foreign_keys
            }

            expected_foreign_keys = {
                (
                    "created_by_user_id",
                    "analyst_users",
                    "user_id",
                    "RESTRICT",
                )
            }

            if actual_foreign_keys != expected_foreign_keys:
                raise RuntimeError(
                    "Unexpected connector registry foreign-key definitions."
                )

            table_row = connection.execute("""
                SELECT sql FROM sqlite_master
                WHERE type='table' AND name='connector_registry'
            """).fetchone()

            normalized_sql = " ".join(table_row[0].upper().split())

            required_constraints = (
                "CHECK (LENGTH(NAME) BETWEEN 1 AND 100)",
                "CHECK (NAME = TRIM(NAME))",
                "CHECK (LENGTH(CONNECTOR_TYPE) BETWEEN 1 AND 64)",
                "CHECK (CONNECTOR_TYPE = TRIM(CONNECTOR_TYPE))",
                "UNIQUE (NAME)",
            )

            for constraint in required_constraints:
                if constraint not in normalized_sql:
                    raise RuntimeError(
                        "Required connector registry constraint is missing "
                        f"or invalid: {constraint}"
                    )

            rows = connection.execute("""
                SELECT connector_id, enabled, configuration
                FROM connector_registry
            """).fetchall()

            for connector_id, enabled, configuration in rows:
                if enabled not in (0, 1):
                    raise RuntimeError(
                        "Invalid connector enabled value for: "
                        f"{connector_id}"
                    )

                try:
                    decoded = json.loads(configuration)
                except (TypeError, ValueError):
                    raise RuntimeError(
                        "Invalid connector configuration JSON for: "
                        f"{connector_id}"
                    ) from None

                if not isinstance(decoded, dict):
                    raise RuntimeError(
                        "Connector configuration must be a JSON object for: "
                        f"{connector_id}"
                    )

            connection.execute("""
                INSERT OR IGNORE INTO schema_migrations (version, applied_at)
                VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            """, (CONNECTOR_REGISTRY_MIGRATION,))

            connection.commit()

        except Exception:
            connection.rollback()
            raise

    finally:
        raw_connection.close()


INGESTION_TOKENS_MIGRATION = "20261220_ingestion_tokens"


def migrate_ingestion_tokens(engine: Engine) -> None:
    """Validate and register the scoped ingestion-token schema."""
    expected_columns = {
        "token_id": ("VARCHAR(36)", 1, 1),
        "label": ("VARCHAR(100)", 1, 0),
        "token_hash": ("VARCHAR(64)", 1, 0),
        "created_by_user_id": ("VARCHAR(36)", 1, 0),
        "created_at": ("VARCHAR(40)", 1, 0),
        "expires_at": ("VARCHAR(40)", 1, 0),
        "last_used_at": ("VARCHAR(40)", 0, 0),
        "revoked_at": ("VARCHAR(40)", 0, 0),
    }

    required_constraints = (
        "CHECK (LENGTH(LABEL) BETWEEN 1 AND 100)",
        "CHECK (LABEL = TRIM(LABEL))",
        "CHECK (LENGTH(TOKEN_HASH) = 64)",
        "CHECK (EXPIRES_AT > CREATED_AT)",
        "CHECK (REVOKED_AT IS NULL OR REVOKED_AT >= CREATED_AT)",
        "UNIQUE (TOKEN_HASH)",
    )

    required_indexes = {
        "ix_ingestion_tokens_creator",
        "ix_ingestion_tokens_expiry",
    }

    raw_connection = engine.raw_connection()
    connection = raw_connection.driver_connection

    try:
        connection.execute("BEGIN IMMEDIATE")

        try:
            table_exists = connection.execute("""
                SELECT 1 FROM sqlite_master
                WHERE type='table' AND name='ingestion_tokens'
            """).fetchone()

            if table_exists is None:
                raise RuntimeError(
                    "Ingestion-token migration requires ingestion_tokens "
                    "to exist."
                )

            connection.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(100) PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
            """)

            actual_columns = {
                row[1]: (row[2].upper(), row[3], row[5])
                for row in connection.execute(
                    'PRAGMA table_info("ingestion_tokens")'
                ).fetchall()
            }

            if actual_columns != expected_columns:
                raise RuntimeError(
                    "Unexpected ingestion_tokens column definitions: "
                    f"{actual_columns}"
                )

            foreign_keys = connection.execute(
                'PRAGMA foreign_key_list("ingestion_tokens")'
            ).fetchall()

            actual_foreign_keys = {
                (row[3], row[2], row[4], row[6].upper())
                for row in foreign_keys
            }

            expected_foreign_keys = {
                (
                    "created_by_user_id",
                    "analyst_users",
                    "user_id",
                    "RESTRICT",
                )
            }

            if actual_foreign_keys != expected_foreign_keys:
                raise RuntimeError(
                    "Unexpected ingestion-token foreign-key definitions."
                )

            table_row = connection.execute("""
                SELECT sql FROM sqlite_master
                WHERE type='table' AND name='ingestion_tokens'
            """).fetchone()

            normalized_sql = " ".join(table_row[0].upper().split())

            for constraint in required_constraints:
                if constraint not in normalized_sql:
                    raise RuntimeError(
                        "Required ingestion-token constraint is missing "
                        f"or invalid: {constraint}"
                    )

            actual_indexes = {
                row[1]
                for row in connection.execute(
                    'PRAGMA index_list("ingestion_tokens")'
                ).fetchall()
            }

            if not required_indexes.issubset(actual_indexes):
                raise RuntimeError(
                    "Required ingestion-token indexes are missing: "
                    f"{sorted(required_indexes - actual_indexes)}"
                )

            invalid_rows = connection.execute("""
                SELECT token_id
                FROM ingestion_tokens
                WHERE length(label) NOT BETWEEN 1 AND 100
                   OR label != trim(label)
                   OR length(token_hash) != 64
                   OR expires_at <= created_at
                   OR (
                       revoked_at IS NOT NULL
                       AND revoked_at < created_at
                   )
                LIMIT 1
            """).fetchone()

            if invalid_rows is not None:
                raise RuntimeError(
                    "Invalid ingestion-token data for token: "
                    f"{invalid_rows[0]}"
                )

            connection.execute("""
                INSERT OR IGNORE INTO schema_migrations (version, applied_at)
                VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            """, (INGESTION_TOKENS_MIGRATION,))

            connection.commit()

        except Exception:
            connection.rollback()
            raise

    finally:
        raw_connection.close()


AI_ANALYSIS_RECORDS_MIGRATION = "20261221_ai_analysis_records"


def migrate_ai_analysis_records(engine: Engine) -> None:
    """Validate and register immutable AI analysis records."""
    import hashlib
    import json

    expected_columns = {
        "analysis_id": ("VARCHAR(36)", 1, 1),
        "incident_id": ("VARCHAR(36)", 1, 0),
        "requested_by_user_id": ("VARCHAR(36)", 1, 0),
        "provider": ("VARCHAR(64)", 1, 0),
        "model": ("VARCHAR(128)", 1, 0),
        "prompt_version": ("VARCHAR(40)", 1, 0),
        "evidence_snapshot_version": ("VARCHAR(20)", 1, 0),
        "evidence_snapshot": ("JSON", 1, 0),
        "evidence_snapshot_hash": ("VARCHAR(64)", 1, 0),
        "result": ("JSON", 0, 0),
        "status": ("VARCHAR(20)", 1, 0),
        "failure_code": ("VARCHAR(50)", 0, 0),
        "created_at": ("VARCHAR(40)", 1, 0),
    }

    required_constraints = (
        "CHECK (STATUS IN ('SUCCEEDED', 'FAILED'))",
        "CHECK (LENGTH(PROVIDER) BETWEEN 1 AND 64)",
        "CHECK (LENGTH(MODEL) BETWEEN 1 AND 128)",
        "CHECK (LENGTH(PROMPT_VERSION) BETWEEN 1 AND 40)",
        "CHECK (LENGTH(EVIDENCE_SNAPSHOT_VERSION) BETWEEN 1 AND 20)",
        "CHECK (LENGTH(EVIDENCE_SNAPSHOT_HASH) = 64)",
        "(STATUS = 'SUCCEEDED' AND RESULT IS NOT NULL "
        "AND FAILURE_CODE IS NULL) OR "
        "(STATUS = 'FAILED' AND RESULT IS NULL "
        "AND FAILURE_CODE IS NOT NULL)",
    )

    required_foreign_keys = {
        ("incident_id", "incidents", "incident_id", "RESTRICT"),
        (
            "requested_by_user_id",
            "analyst_users",
            "user_id",
            "RESTRICT",
        ),
    }

    required_indexes = {
        "ix_ai_analysis_incident_timeline",
        "ix_ai_analysis_requester_timeline",
    }

    required_triggers = {
        "trg_ai_analysis_records_no_update",
        "trg_ai_analysis_records_no_delete",
    }

    raw_connection = engine.raw_connection()
    connection = raw_connection.driver_connection

    try:
        connection.execute("BEGIN IMMEDIATE")

        try:
            table_exists = connection.execute("""
                SELECT 1 FROM sqlite_master
                WHERE type='table' AND name='ai_analysis_records'
            """).fetchone()

            if table_exists is None:
                raise RuntimeError(
                    "AI analysis migration requires ai_analysis_records "
                    "to exist."
                )

            connection.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(100) PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
            """)

            actual_columns = {
                row[1]: (row[2].upper(), row[3], row[5])
                for row in connection.execute(
                    'PRAGMA table_info("ai_analysis_records")'
                ).fetchall()
            }

            if actual_columns != expected_columns:
                raise RuntimeError(
                    "Unexpected ai_analysis_records column definitions: "
                    f"{actual_columns}"
                )

            foreign_keys = connection.execute(
                'PRAGMA foreign_key_list("ai_analysis_records")'
            ).fetchall()

            actual_foreign_keys = {
                (row[3], row[2], row[4], row[6].upper())
                for row in foreign_keys
            }

            if actual_foreign_keys != required_foreign_keys:
                raise RuntimeError(
                    "Unexpected AI analysis foreign-key definitions."
                )

            table_row = connection.execute("""
                SELECT sql FROM sqlite_master
                WHERE type='table' AND name='ai_analysis_records'
            """).fetchone()

            normalized_sql = " ".join(table_row[0].upper().split())

            for constraint in required_constraints:
                if constraint not in normalized_sql:
                    raise RuntimeError(
                        "Required AI analysis constraint is missing "
                        f"or invalid: {constraint}"
                    )

            actual_indexes = {
                row[1]
                for row in connection.execute(
                    'PRAGMA index_list("ai_analysis_records")'
                ).fetchall()
            }

            if not required_indexes.issubset(actual_indexes):
                raise RuntimeError(
                    "Required AI analysis indexes are missing: "
                    f"{sorted(required_indexes - actual_indexes)}"
                )

            trigger_rows = connection.execute("""
                SELECT name, sql FROM sqlite_master
                WHERE type='trigger'
                  AND tbl_name='ai_analysis_records'
            """).fetchall()

            actual_triggers = {
                row[0]: " ".join(row[1].upper().split())
                for row in trigger_rows
            }

            if not required_triggers.issubset(actual_triggers):
                raise RuntimeError(
                    "Required AI analysis immutability triggers are missing: "
                    f"{sorted(required_triggers - actual_triggers.keys())}"
                )

            required_trigger_fragments = {
                "trg_ai_analysis_records_no_update": (
                    "BEFORE UPDATE ON AI_ANALYSIS_RECORDS",
                    "SELECT RAISE(ABORT, 'AI ANALYSIS RECORDS ARE IMMUTABLE')",
                ),
                "trg_ai_analysis_records_no_delete": (
                    "BEFORE DELETE ON AI_ANALYSIS_RECORDS",
                    "SELECT RAISE(ABORT, 'AI ANALYSIS RECORDS ARE IMMUTABLE')",
                ),
            }

            for trigger_name, fragments in required_trigger_fragments.items():
                trigger_sql = actual_triggers[trigger_name]
                if any(fragment not in trigger_sql for fragment in fragments):
                    raise RuntimeError(
                        "Invalid AI analysis immutability trigger: "
                        f"{trigger_name}"
                    )

            rows = connection.execute("""
                SELECT
                    analysis_id,
                    provider,
                    model,
                    prompt_version,
                    evidence_snapshot_version,
                    evidence_snapshot,
                    evidence_snapshot_hash,
                    result,
                    status,
                    failure_code,
                    created_at
                FROM ai_analysis_records
            """).fetchall()

            for row in rows:
                (
                    analysis_id,
                    provider,
                    model,
                    prompt_version,
                    snapshot_version,
                    snapshot_json,
                    snapshot_hash,
                    result_json,
                    status,
                    failure_code,
                    created_at,
                ) = row

                if (
                    not provider
                    or len(provider) > 64
                    or not model
                    or len(model) > 128
                    or not prompt_version
                    or len(prompt_version) > 40
                    or not snapshot_version
                    or len(snapshot_version) > 20
                    or len(snapshot_hash) != 64
                    or any(
                        character not in "0123456789abcdef"
                        for character in snapshot_hash
                    )
                    or not created_at
                ):
                    raise RuntimeError(
                        "Invalid AI analysis metadata for record: "
                        f"{analysis_id}"
                    )

                try:
                    snapshot = json.loads(snapshot_json)
                    result = (
                        json.loads(result_json)
                        if result_json is not None
                        else None
                    )
                except (TypeError, ValueError):
                    raise RuntimeError(
                        "Invalid AI analysis JSON for record: "
                        f"{analysis_id}"
                    ) from None

                if not isinstance(snapshot, dict):
                    raise RuntimeError(
                        "AI analysis evidence snapshot must be an object: "
                        f"{analysis_id}"
                    )

                canonical_snapshot = json.dumps(
                    snapshot,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                calculated_hash = hashlib.sha256(
                    canonical_snapshot.encode("utf-8")
                ).hexdigest()

                if calculated_hash != snapshot_hash:
                    raise RuntimeError(
                        "AI analysis evidence snapshot hash mismatch: "
                        f"{analysis_id}"
                    )

                if result is not None and not isinstance(result, dict):
                    raise RuntimeError(
                        "AI analysis result must be an object: "
                        f"{analysis_id}"
                    )

                if (
                    status == "succeeded"
                    and (result is None or failure_code is not None)
                ) or (
                    status == "failed"
                    and (result is not None or not failure_code)
                ) or status not in ("succeeded", "failed"):
                    raise RuntimeError(
                        "Invalid AI analysis status for record: "
                        f"{analysis_id}"
                    )

            connection.execute("""
                INSERT OR IGNORE INTO schema_migrations (version, applied_at)
                VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            """, (AI_ANALYSIS_RECORDS_MIGRATION,))

            connection.commit()

        except Exception:
            connection.rollback()
            raise

    finally:
        raw_connection.close()
