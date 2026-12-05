from datetime import datetime, timezone

import pytest

from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from engine.database.base import Base
from engine.database.models import IncidentAuditEvent, IncidentRecord


@pytest.fixture
def audit_engine():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)

    try:
        yield engine
    finally:
        engine.dispose()


def create_test_incident(session):
    now = datetime.now(timezone.utc)

    incident = IncidentRecord(
        incident_id="test-incident-001",
        title="Test incident",
        description="Incident audit test",
        severity="high",
        correlation_basis="source_ip_and_username",
        first_seen=now,
        last_seen=now,
        detection_ids=[],
        rule_ids=[],
        event_ids=[],
    )

    session.add(incident)
    session.flush()
    return incident


def test_audit_event_persists_with_expected_fields(audit_engine):
    with Session(audit_engine) as session:
        incident = create_test_incident(session)

        audit = IncidentAuditEvent(
            incident_id=incident.incident_id,
            event_type="incident_created",
            actor_type="system",
            details={"source": "test"},
        )

        session.add(audit)
        session.commit()

        stored = session.get(IncidentAuditEvent, audit.id)

        assert stored is not None
        assert stored.incident_id == incident.incident_id
        assert stored.event_type == "incident_created"
        assert stored.actor_type == "system"
        assert stored.actor_id is None
        assert stored.details == {"source": "test"}
        assert stored.occurred_at.tzinfo is not None


def test_audit_event_rejects_invalid_actor_type(audit_engine):
    with Session(audit_engine) as session:
        incident = create_test_incident(session)

        session.add(
            IncidentAuditEvent(
                incident_id=incident.incident_id,
                event_type="incident_created",
                actor_type="unknown",
                details={},
            )
        )

        with pytest.raises(IntegrityError):
            session.commit()


def test_audit_event_cannot_be_updated(audit_engine):
    with Session(audit_engine) as session:
        incident = create_test_incident(session)

        audit = IncidentAuditEvent(
            incident_id=incident.incident_id,
            event_type="incident_created",
            actor_type="system",
            details={},
        )

        session.add(audit)
        session.commit()
        audit_id = audit.id

    with audit_engine.begin() as connection:
        with pytest.raises(IntegrityError, match="immutable"):
            connection.execute(
                text("""
                    UPDATE incident_audit_events
                    SET event_type = 'tampered'
                    WHERE id = :id
                """),
                {"id": audit_id},
            )


def test_audit_event_cannot_be_deleted(audit_engine):
    with Session(audit_engine) as session:
        incident = create_test_incident(session)

        audit = IncidentAuditEvent(
            incident_id=incident.incident_id,
            event_type="incident_created",
            actor_type="system",
            details={},
        )

        session.add(audit)
        session.commit()
        audit_id = audit.id

    with audit_engine.begin() as connection:
        with pytest.raises(IntegrityError, match="immutable"):
            connection.execute(
                text("""
                    DELETE FROM incident_audit_events
                    WHERE id = :id
                """),
                {"id": audit_id},
            )


def test_incident_cannot_be_deleted_while_audit_history_exists(audit_engine):
    with Session(audit_engine) as session:
        incident = create_test_incident(session)

        session.add(
            IncidentAuditEvent(
                incident_id=incident.incident_id,
                event_type="incident_created",
                actor_type="system",
                details={},
            )
        )
        session.commit()

    with audit_engine.begin() as connection:
        with pytest.raises(IntegrityError):
            connection.execute(
                text("""
                    DELETE FROM incidents
                    WHERE incident_id = :incident_id
                """),
                {"incident_id": "test-incident-001"},
            )
