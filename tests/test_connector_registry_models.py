import pytest

from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from engine.database.base import Base
from engine.database.models import AnalystUser, ConnectorRegistry


@pytest.fixture
def registry_engine():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)

    yield engine

    Base.metadata.drop_all(engine)
    engine.dispose()


def create_admin(session):
    user = AnalystUser(
        username="registry.admin",
        password_hash="test-password-hash",
        role="admin",
    )
    session.add(user)
    session.flush()
    return user


def test_connector_registry_defaults_and_persists_configuration(
    registry_engine,
):
    with Session(registry_engine) as session:
        admin = create_admin(session)

        connector = ConnectorRegistry(
            name="Primary Wazuh",
            connector_type="wazuh_jsonl",
            configuration={"path": "/var/ossec/logs/alerts/alerts.json"},
            created_by_user_id=admin.user_id,
        )
        session.add(connector)
        session.commit()

        assert connector.connector_id
        assert connector.enabled is False
        assert connector.configuration == {
            "path": "/var/ossec/logs/alerts/alerts.json"
        }
        assert connector.created_at is not None
        assert connector.updated_at is not None
        assert connector.created_by_user_id == admin.user_id


def test_connector_registry_rejects_duplicate_names(registry_engine):
    with Session(registry_engine) as session:
        admin = create_admin(session)

        session.add_all([
            ConnectorRegistry(
                name="Wazuh",
                connector_type="wazuh_jsonl",
                created_by_user_id=admin.user_id,
            ),
            ConnectorRegistry(
                name="Wazuh",
                connector_type="wazuh_jsonl",
                created_by_user_id=admin.user_id,
            ),
        ])

        with pytest.raises(IntegrityError):
            session.commit()


@pytest.mark.parametrize(
    "name, connector_type",
    [
        ("", "wazuh_jsonl"),
        ("   ", "wazuh_jsonl"),
        ("Valid name", ""),
        ("Valid name", "   "),
    ],
)
def test_connector_registry_rejects_blank_identity_fields(
    registry_engine,
    name,
    connector_type,
):
    with Session(registry_engine) as session:
        admin = create_admin(session)

        session.add(ConnectorRegistry(
            name=name,
            connector_type=connector_type,
            created_by_user_id=admin.user_id,
        ))

        with pytest.raises(IntegrityError):
            session.commit()


def test_connector_registry_requires_existing_creator(registry_engine):
    with Session(registry_engine) as session:
        session.add(ConnectorRegistry(
            name="Unowned connector",
            connector_type="wazuh_jsonl",
            created_by_user_id="00000000-0000-0000-0000-000000000001",
        ))

        with pytest.raises(IntegrityError):
            session.commit()
