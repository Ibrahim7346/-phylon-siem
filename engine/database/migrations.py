"""Versioned SQLite schema migrations for PHYLON."""

import re
import sqlite3
from pathlib import Path

from sqlalchemy.engine import Engine


DETECTION_ID_WIDTH_MIGRATION = "20261126_detection_id_width_68"


SECURITY_AUDIT_EVENTS_MIGRATION = "20261202_security_audit_events"


def migrate_security_audit_events(engine: Engine) -> None:
    """Validate and register the append-only security audit schema."""
    required_columns = {
        "id",
        "actor_user_id",
        "target_user_id",
        "action",
        "outcome",
        "occurred_at",
        "details",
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

            actual_columns = set(
                _column_names(connection, "security_audit_events")
            )

            if actual_columns != required_columns:
                raise RuntimeError(
                    "Unexpected security_audit_events columns: "
                    f"{sorted(actual_columns)}"
                )

            expected_column_definitions = {
                "id": ("INTEGER", 1, 1),
                "actor_user_id": ("VARCHAR(36)", 0, 0),
                "target_user_id": ("VARCHAR(36)", 0, 0),
                "action": ("VARCHAR(50)", 1, 0),
                "outcome": ("VARCHAR(20)", 1, 0),
                "occurred_at": ("VARCHAR(40)", 1, 0),
                "details": ("JSON", 1, 0),
            }

            actual_column_definitions = {
                row[1]: (row[2].upper(), row[3], row[5])
                for row in connection.execute(
                    'PRAGMA table_info("security_audit_events")'
                )
            }

            if actual_column_definitions != expected_column_definitions:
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

            actual_indexes = {
                row[1]
                for row in connection.execute(
                    'PRAGMA index_list("security_audit_events")'
                )
            }

            if not required_indexes.issubset(actual_indexes):
                raise RuntimeError(
                    "Security audit timeline indexes are incomplete."
                )

            for index_name, expected_columns in (
                expected_index_definitions.items()
            ):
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
