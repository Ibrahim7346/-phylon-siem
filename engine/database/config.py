from pathlib import Path

from sqlalchemy import create_engine, event, inspect
from sqlalchemy.orm import sessionmaker

from engine.database.base import Base
from engine.database.migrations import (
    migrate_connector_registry,
    migrate_detection_id_width,
    migrate_ingestion_tokens,
    migrate_security_audit_events,
    migrate_ai_analysis_records,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATABASE_DIR = PROJECT_ROOT / "data"
DATABASE_PATH = DATABASE_DIR / "phylon.db"

DATABASE_URL = f"sqlite:///{DATABASE_PATH}"


def _secure_database_directory(path: Path) -> None:
    """Restrict database directory access to its owning user."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)


def _secure_database_file(path: Path) -> None:
    """Restrict database file access to its owning user."""
    if path.exists():
        path.chmod(0o600)


_secure_database_directory(DATABASE_DIR)

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    echo=False,
)


@event.listens_for(engine, "connect")
def enable_foreign_keys(dbapi_connection, connection_record):
    """Enable SQLite foreign-key enforcement."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()
    _secure_database_file(DATABASE_PATH)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False,
)


def _ensure_collector_checkpoint_fingerprint(bind) -> None:
    """Add the checkpoint fingerprint column to older databases if needed."""
    inspector = inspect(bind)

    if "collector_checkpoints" not in inspector.get_table_names():
        return

    columns = {
        column["name"]
        for column in inspector.get_columns("collector_checkpoints")
    }

    if "content_fingerprint" not in columns:
        with bind.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE collector_checkpoints "
                "ADD COLUMN content_fingerprint VARCHAR(64)"
            )


def _ensure_collector_checkpoint_journal_cursor(bind) -> None:
    """Add the journal cursor column to older databases if needed."""
    inspector = inspect(bind)

    if "collector_checkpoints" not in inspector.get_table_names():
        return

    columns = {
        column["name"]
        for column in inspector.get_columns("collector_checkpoints")
    }

    if "journal_cursor" not in columns:
        with bind.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE collector_checkpoints "
                "ADD COLUMN journal_cursor TEXT"
            )


def create_tables() -> None:
    """Create all PHYLON database tables and apply required schema updates."""
    # Import models so their tables are registered with Base.metadata.
    from engine.database import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _ensure_collector_checkpoint_fingerprint(engine)
    _ensure_collector_checkpoint_journal_cursor(engine)
    migrate_detection_id_width(engine)
    from engine.database.migrations import migrate_detection_rule_parameters
    migrate_detection_rule_parameters(engine)
    migrate_security_audit_events(engine)
    from engine.database.migrations import migrate_security_audit_integrity
    migrate_security_audit_integrity(engine)
    from engine.database.migrations import migrate_event_record_integrity
    migrate_event_record_integrity(engine)
    from engine.database.migrations import migrate_collector_checkpoint_state
    migrate_collector_checkpoint_state(engine)
    migrate_connector_registry(engine)
    migrate_ingestion_tokens(engine)
    migrate_ai_analysis_records(engine)
