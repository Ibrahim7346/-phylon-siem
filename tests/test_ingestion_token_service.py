from datetime import datetime, timedelta, timezone

import pytest

from sqlalchemy import create_engine, select, event
from sqlalchemy.orm import Session

from engine.auth.ingestion_service import (
    IngestionTokenError,
    IngestionTokenManagementError,
    create_ingestion_token,
    list_ingestion_tokens,
    revoke_all_user_ingestion_tokens,
    revoke_ingestion_token,
    validate_ingestion_token,
)
from engine.auth.ingestion_tokens import hash_ingestion_token
from engine.auth.service import create_analyst
from engine.database.base import Base
from engine.database.models import IngestionToken


@pytest.fixture
def token_engine():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


def create_admin(session, username="administrator"):
    admin = create_analyst(
        session,
        username,
        "Strong-Test-Password-123!",
        role="admin",
    )
    session.flush()
    return admin


def create_analyst_user(session, username="operator"):
    user = create_analyst(
        session,
        username,
        "Strong-Test-Password-123!",
        role="analyst",
    )
    session.flush()
    return user


def test_create_ingestion_token_stores_only_hash(token_engine):
    with Session(token_engine) as session:
        admin = create_admin(session)

        token_record, raw_token = create_ingestion_token(
            session,
            label=" Linux collector ",
            created_by_user_id=admin.user_id,
        )
        session.commit()

        stored = session.get(IngestionToken, token_record.token_id)

        assert token_record.label == "Linux collector"
        assert raw_token.startswith("phyl_ing_")
        assert stored.token_hash == hash_ingestion_token(raw_token)
        assert raw_token not in stored.token_hash
        assert stored.expires_at - stored.created_at == timedelta(days=90)


def test_create_ingestion_token_rejects_non_admin(token_engine):
    with Session(token_engine) as session:
        analyst = create_analyst_user(session)

        with pytest.raises(IngestionTokenManagementError):
            create_ingestion_token(
                session,
                label="Collector",
                created_by_user_id=analyst.user_id,
            )


@pytest.mark.parametrize(
    "label",
    ["", " ", "x" * 101, None],
)
def test_create_ingestion_token_rejects_invalid_label(token_engine, label):
    with Session(token_engine) as session:
        admin = create_admin(session)

        with pytest.raises(ValueError):
            create_ingestion_token(
                session,
                label=label,
                created_by_user_id=admin.user_id,
            )


@pytest.mark.parametrize("days", [0, -1, 366, True, 1.5, "90"])
def test_create_ingestion_token_rejects_invalid_lifetime(token_engine, days):
    with Session(token_engine) as session:
        admin = create_admin(session)

        with pytest.raises(ValueError):
            create_ingestion_token(
                session,
                label="Collector",
                created_by_user_id=admin.user_id,
                expires_in_days=days,
            )


def test_list_ingestion_tokens_returns_metadata_records(token_engine):
    with Session(token_engine) as session:
        admin = create_admin(session)

        created, raw_token = create_ingestion_token(
            session,
            label="Collector",
            created_by_user_id=admin.user_id,
        )
        session.commit()

        listed = list_ingestion_tokens(session)

        assert len(listed) == 1
        assert listed[0].token_id == created.token_id
        assert not hasattr(listed[0], "token")
        assert raw_token not in repr(listed[0])


def test_validate_ingestion_token_updates_last_used(token_engine):
    with Session(token_engine) as session:
        admin = create_admin(session)
        record, raw_token = create_ingestion_token(
            session,
            label="Collector",
            created_by_user_id=admin.user_id,
        )
        session.commit()

        validated = validate_ingestion_token(session, raw_token)

        assert validated.token_id == record.token_id
        assert validated.last_used_at is not None


@pytest.mark.parametrize("raw_token", ["", "invalid", "phyl_ing_short"])
def test_validate_ingestion_token_rejects_invalid_format(
    token_engine,
    raw_token,
):
    with Session(token_engine) as session:
        with pytest.raises(IngestionTokenError):
            validate_ingestion_token(session, raw_token)


def test_validate_ingestion_token_rejects_unknown_token(token_engine):
    with Session(token_engine) as session:
        with pytest.raises(IngestionTokenError):
            validate_ingestion_token(
                session,
                "phyl_ing_" + "A" * 43,
            )


def test_validate_ingestion_token_rejects_expired_token(
    token_engine,
    monkeypatch,
):
    import engine.auth.ingestion_service as ingestion_service

    with Session(token_engine) as session:
        admin = create_admin(session)
        record, raw_token = create_ingestion_token(
            session,
            label="Collector",
            created_by_user_id=admin.user_id,
            expires_in_days=1,
        )
        session.commit()

        future = record.expires_at + timedelta(seconds=1)
        monkeypatch.setattr(
            ingestion_service,
            "_utc_now",
            lambda: future,
        )

        with pytest.raises(IngestionTokenError):
            validate_ingestion_token(session, raw_token)


def test_revoke_ingestion_token(token_engine):
    with Session(token_engine) as session:
        admin = create_admin(session)
        record, raw_token = create_ingestion_token(
            session,
            label="Collector",
            created_by_user_id=admin.user_id,
        )
        session.commit()

        assert revoke_ingestion_token(session, record.token_id) is True
        session.commit()

        assert revoke_ingestion_token(session, record.token_id) is False

        with pytest.raises(IngestionTokenError):
            validate_ingestion_token(session, raw_token)


def test_revoke_all_user_ingestion_tokens(token_engine):
    with Session(token_engine) as session:
        admin = create_admin(session)

        first, first_secret = create_ingestion_token(
            session,
            label="First",
            created_by_user_id=admin.user_id,
        )
        second, second_secret = create_ingestion_token(
            session,
            label="Second",
            created_by_user_id=admin.user_id,
        )
        session.commit()

        assert revoke_all_user_ingestion_tokens(
            session,
            admin.user_id,
        ) == 2
        session.commit()

        for secret in (first_secret, second_secret):
            with pytest.raises(IngestionTokenError):
                validate_ingestion_token(session, secret)

        assert session.get(IngestionToken, first.token_id).revoked_at is not None
        assert session.get(IngestionToken, second.token_id).revoked_at is not None


def test_validate_rejects_token_when_issuer_is_demoted(token_engine):
    with Session(token_engine) as session:
        admin = create_admin(session)
        record, raw_token = create_ingestion_token(
            session,
            label="Collector",
            created_by_user_id=admin.user_id,
        )
        admin.role = "analyst"
        session.commit()

        with pytest.raises(IngestionTokenError):
            validate_ingestion_token(session, raw_token)
