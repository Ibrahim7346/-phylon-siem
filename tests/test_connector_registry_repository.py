import pytest

from sqlalchemy import create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from engine.database.base import Base
from engine.database.models import AnalystUser, ConnectorRegistry
from engine.database.repository import (
    ConnectorNotFoundError,
    create_connector,
    get_connector,
    list_connectors,
    update_connector,
)


@pytest.fixture
def session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)

    with Session(engine) as test_session:
        yield test_session
        test_session.rollback()

    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def admin_user(session):
    user = AnalystUser(
        username="connectoradmin",
        password_hash="test-password-hash",
        role="admin",
    )
    session.add(user)
    session.flush()
    return user


def register_connector(session, admin_user, **overrides):
    values = {
        "name": "Wazuh Manager",
        "connector_type": "wazuh_jsonl",
        "configuration": {"path": "/var/ossec/logs/alerts/alerts.json"},
        "created_by_user_id": admin_user.user_id,
    }
    values.update(overrides)
    return create_connector(session, **values)


def test_create_connector_uses_expected_defaults(session, admin_user):
    connector = register_connector(session, admin_user)

    assert connector.connector_id
    assert connector.name == "Wazuh Manager"
    assert connector.connector_type == "wazuh_jsonl"
    assert connector.enabled is False
    assert connector.configuration == {
        "path": "/var/ossec/logs/alerts/alerts.json"
    }
    assert connector.created_by_user_id == admin_user.user_id
    assert connector.created_at is not None
    assert connector.updated_at is not None


def test_create_connector_can_set_enabled_explicitly(session, admin_user):
    connector = register_connector(
        session,
        admin_user,
        enabled=True,
    )

    assert connector.enabled is True


def test_get_and_list_connectors(session, admin_user):
    first = register_connector(session, admin_user)
    second = register_connector(
        session,
        admin_user,
        name="Second Connector",
    )
    session.flush()

    retrieved = get_connector(session, first.connector_id)
    listed = list_connectors(session)

    assert retrieved is not None
    assert retrieved.connector_id == first.connector_id
    assert {item.connector_id for item in listed} == {
        first.connector_id,
        second.connector_id,
    }


def test_get_connector_returns_none_for_missing_id(session):
    assert get_connector(session, "missing-connector-id") is None


def test_list_connectors_supports_pagination(session, admin_user):
    first = register_connector(session, admin_user, name="Connector One")
    second = register_connector(session, admin_user, name="Connector Two")
    third = register_connector(session, admin_user, name="Connector Three")
    session.flush()

    all_records = list_connectors(session, limit=10)
    page = list_connectors(session, limit=1, offset=1)

    assert len(all_records) == 3
    assert len(page) == 1
    assert page[0].connector_id == all_records[1].connector_id


def test_update_connector_changes_mutable_fields(session, admin_user):
    connector = register_connector(session, admin_user)
    original_updated_at = connector.updated_at

    updated = update_connector(
        session,
        connector.connector_id,
        name="Production Wazuh",
        configuration={"path": "/data/alerts.json", "format": "jsonl"},
        enabled=True,
    )

    assert updated.name == "Production Wazuh"
    assert updated.configuration == {
        "path": "/data/alerts.json",
        "format": "jsonl",
    }
    assert updated.enabled is True
    assert updated.connector_type == "wazuh_jsonl"
    assert updated.created_by_user_id == admin_user.user_id
    assert updated.updated_at >= original_updated_at


def test_update_connector_can_change_only_enabled(session, admin_user):
    connector = register_connector(session, admin_user)

    updated = update_connector(
        session,
        connector.connector_id,
        enabled=True,
    )

    assert updated.enabled is True
    assert updated.name == "Wazuh Manager"


def test_update_missing_connector_raises(session):
    with pytest.raises(ConnectorNotFoundError):
        update_connector(
            session,
            "missing-connector-id",
            enabled=True,
        )


@pytest.mark.parametrize(
    "configuration",
    [
        [],
        "not-an-object",
        None,
        {"value": object()},
        {"value": float("nan")},
        {"value": float("inf")},
    ],
)
def test_create_connector_rejects_invalid_configuration(
    session,
    admin_user,
    configuration,
):
    with pytest.raises(ValueError, match="configuration"):
        register_connector(
            session,
            admin_user,
            configuration=configuration,
        )


@pytest.mark.parametrize(
    "name",
    [
        "",
        " ",
        " Leading",
        "Trailing ",
        "x" * 101,
    ],
)
def test_create_connector_rejects_invalid_name(
    session,
    admin_user,
    name,
):
    with pytest.raises(ValueError, match="name"):
        register_connector(session, admin_user, name=name)


def test_create_connector_rejects_invalid_enabled_value(
    session,
    admin_user,
):
    with pytest.raises(ValueError, match="enabled"):
        register_connector(
            session,
            admin_user,
            enabled=1,
        )


def test_duplicate_connector_name_is_rejected(session, admin_user):
    register_connector(session, admin_user)
    session.flush()

    with pytest.raises(IntegrityError):
        register_connector(
            session,
            admin_user,
            name="Wazuh Manager",
        )

    session.rollback()


def test_connector_requires_existing_creator(session):
    with pytest.raises(IntegrityError):
        create_connector(
            session,
            name="Orphan Connector",
            connector_type="wazuh_jsonl",
            configuration={},
            created_by_user_id="00000000-0000-0000-0000-000000000000",
        )

    session.rollback()


def test_update_rejects_invalid_configuration(session, admin_user):
    connector = register_connector(session, admin_user)

    with pytest.raises(ValueError, match="configuration"):
        update_connector(
            session,
            connector.connector_id,
            configuration={"invalid": float("nan")},
        )


def test_repository_operations_do_not_commit(session, admin_user):
    connector = register_connector(session, admin_user)
    connector_id = connector.connector_id

    assert session.in_transaction()

    session.rollback()

    assert session.scalar(
        select(ConnectorRegistry).where(
            ConnectorRegistry.connector_id == connector_id
        )
    ) is None
