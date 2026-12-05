from datetime import timedelta
from uuid import UUID

import pytest

from sqlalchemy import create_engine, event, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from engine.database.base import Base
from engine.database.models import AnalystSession, AnalystUser, utc_now


@pytest.fixture
def auth_engine():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)

    yield engine

    Base.metadata.drop_all(engine)
    engine.dispose()


def test_analyst_user_defaults_and_uuid(auth_engine):
    with Session(auth_engine) as session:
        user = AnalystUser(
            username="operator",
            password_hash="test-argon2-hash",
        )
        session.add(user)
        session.commit()

        assert UUID(user.user_id)
        assert user.role == "analyst"
        assert user.enabled is True
        assert user.created_at is not None
        assert user.last_login_at is None


def test_analyst_user_accepts_valid_roles(auth_engine):
    with Session(auth_engine) as session:
        for index, role in enumerate(("admin", "analyst", "read_only")):
            session.add(
                AnalystUser(
                    username=f"user{index}",
                    password_hash="test-hash",
                    role=role,
                )
            )

        session.commit()

        assert session.query(AnalystUser).count() == 3


@pytest.mark.parametrize(
    "username,role",
    [
        ("Operator", "analyst"),
        (" operator", "analyst"),
        ("op", "analyst"),
        ("operator", "superuser"),
    ],
)
def test_analyst_user_rejects_invalid_username_or_role(
    auth_engine,
    username,
    role,
):
    with Session(auth_engine) as session:
        session.add(
            AnalystUser(
                username=username,
                password_hash="test-hash",
                role=role,
            )
        )

        with pytest.raises(IntegrityError):
            session.commit()


def test_analyst_user_rejects_duplicate_username(auth_engine):
    with Session(auth_engine) as session:
        session.add_all([
            AnalystUser(
                username="operator",
                password_hash="hash-one",
            ),
            AnalystUser(
                username="operator",
                password_hash="hash-two",
            ),
        ])

        with pytest.raises(IntegrityError):
            session.commit()


def test_analyst_user_rejects_empty_password_hash(auth_engine):
    with Session(auth_engine) as session:
        session.add(
            AnalystUser(
                username="operator",
                password_hash="",
            )
        )

        with pytest.raises(IntegrityError):
            session.commit()


def test_analyst_session_requires_existing_user(auth_engine):
    with Session(auth_engine) as session:
        session.add(
            AnalystSession(
                token_hash="a" * 64,
                user_id="00000000-0000-0000-0000-000000000000",
                expires_at=utc_now() + timedelta(hours=1),
            )
        )

        with pytest.raises(IntegrityError):
            session.commit()


def test_analyst_session_creation_and_revocation(auth_engine):
    with Session(auth_engine) as session:
        user = AnalystUser(
            username="operator",
            password_hash="test-hash",
        )
        session.add(user)
        session.flush()

        created = utc_now()
        analyst_session = AnalystSession(
            token_hash="b" * 64,
            user_id=user.user_id,
            created_at=created,
            expires_at=created + timedelta(hours=1),
        )

        session.add(analyst_session)
        session.commit()

        assert analyst_session.user_id == user.user_id
        assert analyst_session.revoked_at is None
        assert analyst_session.last_used_at is None

        analyst_session.revoked_at = utc_now()
        session.commit()

        assert analyst_session.revoked_at is not None


def test_analyst_session_rejects_invalid_expiry(auth_engine):
    with Session(auth_engine) as session:
        user = AnalystUser(
            username="operator",
            password_hash="test-hash",
        )
        session.add(user)
        session.flush()

        created = utc_now()
        session.add(
            AnalystSession(
                token_hash="c" * 64,
                user_id=user.user_id,
                created_at=created,
                expires_at=created,
            )
        )

        with pytest.raises(IntegrityError):
            session.commit()


def test_analyst_session_indexes_exist(auth_engine):
    indexes = {
        index["name"]
        for index in inspect(auth_engine).get_indexes("analyst_sessions")
    }

    assert "ix_analyst_sessions_user_id" in indexes
    assert "ix_analyst_sessions_expires_at" in indexes
