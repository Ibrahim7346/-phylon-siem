from datetime import timedelta

import pytest

from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session

from engine.auth.service import (
    AccountError,
    AuthenticationError,
    authenticate_analyst,
    change_analyst_password,
    create_analyst,
    normalize_username,
    list_analysts,
    update_analyst,
    revoke_all_user_sessions,
    revoke_session,
    validate_session,
)
from engine.auth.tokens import hash_session_token
from engine.auth.ingestion_service import (
    IngestionTokenError,
    create_ingestion_token,
    validate_ingestion_token,
)
from engine.database.base import Base
from engine.database.models import AnalystSession, AnalystUser, IngestionToken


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


def create_test_user(session, username="operator", enabled=True):
    user = create_analyst(
        session,
        username=username,
        password="Strong-Test-Password-123!",
    )
    user.enabled = enabled
    session.commit()
    return user


def test_username_normalization():
    assert normalize_username("  Operator  ") == "operator"


@pytest.mark.parametrize("username", ["ab", "", "  ", None, 123])
def test_username_normalization_rejects_invalid_values(username):
    with pytest.raises(ValueError):
        normalize_username(username)


def test_create_analyst_hashes_password_and_normalizes_username(auth_engine):
    with Session(auth_engine) as session:
        user = create_analyst(
            session,
            "  Operator  ",
            "Strong-Test-Password-123!",
            role="admin",
        )
        session.commit()

        assert user.username == "operator"
        assert user.role == "admin"
        assert user.enabled is True
        assert user.password_hash != "Strong-Test-Password-123!"
        assert user.password_hash.startswith("$argon2")


def test_create_analyst_rejects_short_password(auth_engine):
    with Session(auth_engine) as session:
        with pytest.raises(ValueError):
            create_analyst(session, "operator", "short")


def test_create_analyst_rejects_invalid_role(auth_engine):
    with Session(auth_engine) as session:
        with pytest.raises(ValueError):
            create_analyst(
                session,
                "operator",
                "Strong-Test-Password-123!",
                role="superuser",
            )


def test_create_analyst_rejects_duplicate_username(auth_engine):
    with Session(auth_engine) as session:
        create_test_user(session)

        with pytest.raises(AccountError):
            create_analyst(
                session,
                " OPERATOR ",
                "Another-Strong-Password-123!",
            )


def test_authentication_creates_hashed_session(auth_engine):
    with Session(auth_engine) as session:
        user = create_test_user(session)

        authenticated_user, raw_token = authenticate_analyst(
            session,
            " OPERATOR ",
            "Strong-Test-Password-123!",
        )
        session.commit()

        stored_session = session.get(
            AnalystSession,
            hash_session_token(raw_token),
        )

        assert authenticated_user.user_id == user.user_id
        assert stored_session is not None
        assert stored_session.token_hash != raw_token
        assert stored_session.expires_at > stored_session.created_at
        assert authenticated_user.last_login_at is not None


def test_authentication_rejects_unknown_username(auth_engine):
    with Session(auth_engine) as session:
        with pytest.raises(AuthenticationError):
            authenticate_analyst(
                session,
                "unknown",
                "Strong-Test-Password-123!",
            )


def test_authentication_rejects_wrong_password(auth_engine):
    with Session(auth_engine) as session:
        create_test_user(session)

        with pytest.raises(AuthenticationError):
            authenticate_analyst(
                session,
                "operator",
                "Wrong-Password-123!",
            )


def test_authentication_rejects_disabled_account(auth_engine):
    with Session(auth_engine) as session:
        create_test_user(session, enabled=False)

        with pytest.raises(AuthenticationError):
            authenticate_analyst(
                session,
                "operator",
                "Strong-Test-Password-123!",
            )


def test_authentication_rejects_invalid_session_lifetime(auth_engine):
    with Session(auth_engine) as session:
        create_test_user(session)

        with pytest.raises(ValueError):
            authenticate_analyst(
                session,
                "operator",
                "Strong-Test-Password-123!",
                session_lifetime=timedelta(seconds=0),
            )


def test_validate_session_updates_last_used(auth_engine):
    with Session(auth_engine) as session:
        user = create_test_user(session)
        _, raw_token = authenticate_analyst(
            session,
            "operator",
            "Strong-Test-Password-123!",
        )
        session.commit()

        authenticated_user = validate_session(session, raw_token)
        session.commit()

        stored_session = session.get(
            AnalystSession,
            hash_session_token(raw_token),
        )

        assert authenticated_user.user_id == user.user_id
        assert stored_session.last_used_at is not None


def test_validate_session_rejects_unknown_token(auth_engine):
    with Session(auth_engine) as session:
        with pytest.raises(AuthenticationError):
            validate_session(session, "unknown-token")


def test_validate_session_rejects_expired_session(auth_engine):
    with Session(auth_engine) as session:
        create_test_user(session)
        _, raw_token = authenticate_analyst(
            session,
            "operator",
            "Strong-Test-Password-123!",
        )

        stored_session = session.get(
            AnalystSession,
            hash_session_token(raw_token),
        )
        past_created_at = stored_session.created_at - timedelta(hours=2)
        stored_session.created_at = past_created_at
        stored_session.expires_at = past_created_at + timedelta(hours=1)
        session.commit()

        with pytest.raises(AuthenticationError):
            validate_session(session, raw_token)


def test_validate_session_rejects_revoked_session(auth_engine):
    with Session(auth_engine) as session:
        create_test_user(session)
        _, raw_token = authenticate_analyst(
            session,
            "operator",
            "Strong-Test-Password-123!",
        )
        session.commit()

        assert revoke_session(session, raw_token) is True
        session.commit()

        with pytest.raises(AuthenticationError):
            validate_session(session, raw_token)


def test_validate_session_rejects_disabled_user(auth_engine):
    with Session(auth_engine) as session:
        user = create_test_user(session)
        _, raw_token = authenticate_analyst(
            session,
            "operator",
            "Strong-Test-Password-123!",
        )
        session.commit()

        user.enabled = False
        session.commit()

        with pytest.raises(AuthenticationError):
            validate_session(session, raw_token)


def test_revoke_session_is_idempotent(auth_engine):
    with Session(auth_engine) as session:
        create_test_user(session)
        _, raw_token = authenticate_analyst(
            session,
            "operator",
            "Strong-Test-Password-123!",
        )
        session.commit()

        assert revoke_session(session, raw_token) is True
        session.commit()

        assert revoke_session(session, raw_token) is False



def test_change_analyst_password_updates_hash_and_revokes_sessions(auth_engine):
    with Session(auth_engine) as session:
        user = create_test_user(session)

        authenticate_analyst(
            session, "operator", "Strong-Test-Password-123!"
        )
        authenticate_analyst(
            session, "operator", "Strong-Test-Password-123!"
        )
        session.commit()

        revoked_count = change_analyst_password(
            session,
            user.user_id,
            "Strong-Test-Password-123!",
            "New-Strong-Password-456!",
        )
        session.commit()

        assert revoked_count == 2

        active_sessions = session.scalars(
            select(AnalystSession).where(
                AnalystSession.user_id == user.user_id,
                AnalystSession.revoked_at.is_(None),
            )
        ).all()
        assert active_sessions == []

        with pytest.raises(AuthenticationError):
            authenticate_analyst(
                session, "operator", "Strong-Test-Password-123!"
            )

        authenticated_user, _ = authenticate_analyst(
            session, "operator", "New-Strong-Password-456!"
        )
        assert authenticated_user.user_id == user.user_id


def test_change_analyst_password_rejects_wrong_current_password(auth_engine):
    with Session(auth_engine) as session:
        user = create_test_user(session)
        original_hash = user.password_hash

        authenticate_analyst(
            session, "operator", "Strong-Test-Password-123!"
        )
        session.commit()

        with pytest.raises(AuthenticationError):
            change_analyst_password(
                session,
                user.user_id,
                "Wrong-Current-Password!",
                "New-Strong-Password-456!",
            )

        session.rollback()
        session.refresh(user)

        assert user.password_hash == original_hash

        active_sessions = session.scalars(
            select(AnalystSession).where(
                AnalystSession.user_id == user.user_id,
                AnalystSession.revoked_at.is_(None),
            )
        ).all()
        assert len(active_sessions) == 1


def test_change_analyst_password_rejects_short_new_password(auth_engine):
    with Session(auth_engine) as session:
        user = create_test_user(session)
        original_hash = user.password_hash

        with pytest.raises(ValueError, match="at least 12 characters"):
            change_analyst_password(
                session,
                user.user_id,
                "Strong-Test-Password-123!",
                "short",
            )

        session.rollback()
        session.refresh(user)

        assert user.password_hash == original_hash


def test_revoke_all_user_sessions(auth_engine):
    with Session(auth_engine) as session:
        user = create_test_user(session)

        authenticate_analyst(
            session,
            "operator",
            "Strong-Test-Password-123!",
        )
        authenticate_analyst(
            session,
            "operator",
            "Strong-Test-Password-123!",
        )
        session.commit()

        revoked_count = revoke_all_user_sessions(session, user.user_id)
        session.commit()

        assert revoked_count == 2

        active_sessions = session.scalars(
            select(AnalystSession).where(
                AnalystSession.user_id == user.user_id,
                AnalystSession.revoked_at.is_(None),
            )
        ).all()

        assert active_sessions == []


@pytest.mark.parametrize(
    "username",
    [
        "ab!",
        ".operator",
        "_operator",
        "-operator",
        "operator.",
        "operator_",
        "operator-",
        "operator name",
        "operator@example.com",
        "opérateur",
        "a" * 65,
    ],
)
def test_username_normalization_rejects_invalid_characters(username):
    with pytest.raises(ValueError):
        normalize_username(username)


@pytest.mark.parametrize("role", [None, 123, [], {}])
def test_create_analyst_rejects_non_string_role(auth_engine, role):
    with Session(auth_engine) as session:
        with pytest.raises(ValueError):
            create_analyst(
                session,
                "operator",
                "Strong-Test-Password-123!",
                role=role,
            )


@pytest.mark.parametrize(
    "password",
    [
        "a" * 1025,
        "é" * 513,
    ],
)
def test_create_analyst_rejects_oversized_password(auth_engine, password):
    with Session(auth_engine) as session:
        with pytest.raises(ValueError):
            create_analyst(session, "operator", password)


def test_create_analyst_accepts_maximum_password_size(auth_engine):
    with Session(auth_engine) as session:
        user = create_analyst(
            session,
            "operator",
            "a" * 1024,
        )

        assert user.password_hash.startswith("$argon2")



def test_list_analysts_ordered_by_username(auth_engine):
    with Session(auth_engine) as session:
        create_analyst(session, "zebra", "Strong-Test-Password-123!")
        create_analyst(session, "alpha", "Strong-Test-Password-123!")
        session.commit()

        users = list_analysts(session)

        assert [user.username for user in users] == ["alpha", "zebra"]


def test_update_analyst_role_revokes_existing_sessions(auth_engine):
    with Session(auth_engine) as session:
        user = create_analyst(
            session, "operator", "Strong-Test-Password-123!"
        )
        _, token = authenticate_analyst(
            session, "operator", "Strong-Test-Password-123!"
        )
        session.commit()

        updated = update_analyst(
            session, user.user_id, role="read_only"
        )
        session.commit()

        assert updated.role == "read_only"

        with pytest.raises(AuthenticationError):
            validate_session(session, token)


def test_update_analyst_prevents_disabling_last_admin(auth_engine):
    with Session(auth_engine) as session:
        admin = create_analyst(
            session, "administrator", "Strong-Test-Password-123!",
            role="admin",
        )
        session.commit()

        with pytest.raises(AccountError):
            update_analyst(
                session, admin.user_id, enabled=False
            )


def test_update_analyst_prevents_admin_self_demotion(auth_engine):
    with Session(auth_engine) as session:
        admin = create_analyst(
            session, "administrator", "Strong-Test-Password-123!",
            role="admin",
        )
        session.commit()

        with pytest.raises(AccountError):
            update_analyst(
                session,
                admin.user_id,
                role="analyst",
                actor_user_id=admin.user_id,
            )


@pytest.mark.parametrize(
    "account_changes",
    [
        {"role": "analyst"},
        {"enabled": False},
    ],
    ids=["admin-demotion", "admin-disable"],
)
def test_losing_admin_access_revokes_issued_ingestion_tokens(
    auth_engine,
    account_changes,
):
    with Session(auth_engine) as session:
        admin = create_analyst(
            session,
            "tokenissuer",
            "Strong-Test-Password-123!",
            role="admin",
        )
        create_analyst(
            session,
            "secondadmin",
            "Strong-Test-Password-456!",
            role="admin",
        )

        token_record, raw_token = create_ingestion_token(
            session,
            label="Production collector",
            created_by_user_id=admin.user_id,
        )
        session.commit()

        update_analyst(
            session,
            admin.user_id,
            **account_changes,
        )
        session.commit()

        revoked_token = session.get(IngestionToken, token_record.token_id)
        assert revoked_token is not None
        assert revoked_token.revoked_at is not None

        with pytest.raises(IngestionTokenError):
            validate_ingestion_token(session, raw_token)
