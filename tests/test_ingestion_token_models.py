from datetime import datetime, timedelta, timezone

import pytest

from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from engine.database.base import Base
from engine.database.models import AnalystUser, IngestionToken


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


def create_admin(session):
    admin = AnalystUser(
        username="ingestion.admin",
        password_hash="test-password-hash",
        role="admin",
    )
    session.add(admin)
    session.flush()
    return admin


def make_token(admin, **overrides):
    now = datetime.now(timezone.utc)
    values = {
        "label": "Production collector",
        "token_hash": "a" * 64,
        "created_by_user_id": admin.user_id,
        "created_at": now,
        "expires_at": now + timedelta(days=90),
    }
    values.update(overrides)
    return IngestionToken(**values)


def test_ingestion_token_persists_metadata_without_raw_secret(token_engine):
    with Session(token_engine) as session:
        admin = create_admin(session)
        token = make_token(admin)

        session.add(token)
        session.commit()

        stored = session.get(IngestionToken, token.token_id)

        assert stored is not None
        assert stored.label == "Production collector"
        assert stored.token_hash == "a" * 64
        assert stored.created_by_user_id == admin.user_id
        assert stored.created_at is not None
        assert stored.expires_at > stored.created_at
        assert stored.last_used_at is None
        assert stored.revoked_at is None
        assert not hasattr(stored, "raw_token")


@pytest.mark.parametrize("label", ["", " ", "   ", "x" * 101])
def test_ingestion_token_rejects_invalid_label(token_engine, label):
    with Session(token_engine) as session:
        admin = create_admin(session)
        session.add(make_token(admin, label=label))

        with pytest.raises(IntegrityError):
            session.commit()


@pytest.mark.parametrize("token_hash", ["", "a" * 63, "a" * 65])
def test_ingestion_token_rejects_invalid_hash_length(token_engine, token_hash):
    with Session(token_engine) as session:
        admin = create_admin(session)
        session.add(make_token(admin, token_hash=token_hash))

        with pytest.raises(IntegrityError):
            session.commit()


def test_ingestion_token_rejects_duplicate_hash(token_engine):
    with Session(token_engine) as session:
        admin = create_admin(session)
        session.add_all([
            make_token(admin),
            make_token(
                admin,
                label="Second collector",
            ),
        ])

        with pytest.raises(IntegrityError):
            session.commit()


def test_ingestion_token_rejects_expiry_before_creation(token_engine):
    with Session(token_engine) as session:
        admin = create_admin(session)
        now = datetime.now(timezone.utc)

        session.add(make_token(
            admin,
            created_at=now,
            expires_at=now - timedelta(seconds=1),
        ))

        with pytest.raises(IntegrityError):
            session.commit()


def test_ingestion_token_rejects_revocation_before_creation(token_engine):
    with Session(token_engine) as session:
        admin = create_admin(session)
        now = datetime.now(timezone.utc)

        session.add(make_token(
            admin,
            created_at=now,
            revoked_at=now - timedelta(seconds=1),
        ))

        with pytest.raises(IntegrityError):
            session.commit()


def test_ingestion_token_requires_existing_creator(token_engine):
    with Session(token_engine) as session:
        session.add(IngestionToken(
            label="Orphan token",
            token_hash="b" * 64,
            created_by_user_id="missing-user",
            expires_at=datetime.now(timezone.utc) + timedelta(days=90),
        ))

        with pytest.raises(IntegrityError):
            session.commit()
