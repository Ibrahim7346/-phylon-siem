"""Analyst account and session authentication services."""

from datetime import datetime, timedelta, timezone
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from engine.auth.passwords import hash_password, verify_password, verify_password_or_dummy
from engine.auth.tokens import generate_session_token, hash_session_token
from engine.database.models import AnalystSession, AnalystUser


VALID_ROLES = {"admin", "analyst", "read_only"}
DEFAULT_SESSION_LIFETIME = timedelta(hours=8)


class AuthenticationError(Exception):
    """Raised when analyst authentication fails."""


class AccountError(Exception):
    """Raised when analyst account operations are invalid."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_username(username: str) -> str:
    """Normalize usernames consistently before storage and lookup."""
    if not isinstance(username, str):
        raise ValueError("Username must be a string.")

    normalized = username.strip().lower()

    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]", normalized):
        raise ValueError(
            "Username must be 3 to 64 characters, use lowercase ASCII "
            "letters, digits, dots, underscores, or hyphens, and begin "
            "and end with a letter or digit."
        )

    return normalized


def create_analyst(
    db: Session,
    username: str,
    password: str,
    role: str = "analyst",
) -> AnalystUser:
    """Create an analyst account. Public registration is not provided."""
    normalized_username = normalize_username(username)

    if not isinstance(role, str) or role not in VALID_ROLES:
        raise ValueError("Invalid analyst role.")

    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("Password must contain at least 12 characters.")

    try:
        password_size = len(password.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("Password must be valid UTF-8 text.") from None

    if password_size > 1024:
        raise ValueError("Password must not exceed 1,024 UTF-8 bytes.")

    existing_user = db.scalar(
        select(AnalystUser).where(
            AnalystUser.username == normalized_username
        )
    )

    if existing_user is not None:
        raise AccountError("Username is already registered.")

    user = AnalystUser(
        username=normalized_username,
        password_hash=hash_password(password),
        role=role,
        enabled=True,
    )

    db.add(user)
    db.flush()

    return user




def change_analyst_password(
    db: Session,
    user_id: str,
    current_password: str,
    new_password: str,
) -> int:
    """Change an analyst password and revoke all active sessions."""
    if not isinstance(current_password, str) or not current_password:
        raise AuthenticationError("Current password is incorrect.")

    try:
        current_password_size = len(current_password.encode("utf-8"))
    except UnicodeEncodeError:
        raise AuthenticationError("Current password is incorrect.") from None

    if current_password_size > 1024:
        raise AuthenticationError("Current password is incorrect.")

    user = db.get(AnalystUser, user_id)

    if user is None or not user.enabled:
        raise AuthenticationError("Current password is incorrect.")

    if not verify_password(current_password, user.password_hash):
        raise AuthenticationError("Current password is incorrect.")

    if not isinstance(new_password, str) or len(new_password) < 12:
        raise ValueError("Password must contain at least 12 characters.")

    try:
        new_password_size = len(new_password.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("Password must be valid UTF-8 text.") from None

    if new_password_size > 1024:
        raise ValueError("Password must not exceed 1,024 UTF-8 bytes.")

    user.password_hash = hash_password(new_password)
    revoked_count = revoke_all_user_sessions(db, user.user_id)

    db.flush()
    return revoked_count



def list_analysts(db: Session) -> list[AnalystUser]:
    """Return analyst accounts ordered by username."""
    return db.scalars(
        select(AnalystUser).order_by(AnalystUser.username)
    ).all()


def update_analyst(
    db: Session,
    user_id: str,
    *,
    role: str | None = None,
    enabled: bool | None = None,
    actor_user_id: str | None = None,
) -> AnalystUser:
    """Update an analyst account and revoke sessions when access changes."""
    if role is None and enabled is None:
        raise ValueError("At least one account field must be provided.")

    if role is not None:
        if not isinstance(role, str) or role not in VALID_ROLES:
            raise ValueError("Invalid analyst role.")

    if enabled is not None and not isinstance(enabled, bool):
        raise ValueError("Enabled must be a boolean.")

    user = db.get(AnalystUser, user_id)

    if user is None:
        raise AccountError("Analyst account not found.")

    new_role = user.role if role is None else role
    new_enabled = user.enabled if enabled is None else enabled

    if (
        actor_user_id == user_id
        and (new_role != "admin" or not new_enabled)
    ):
        raise AccountError("Administrators cannot remove their own access.")

    if (
        user.role == "admin"
        and user.enabled
        and (new_role != "admin" or not new_enabled)
    ):
        enabled_admins = db.scalars(
            select(AnalystUser).where(
                AnalystUser.role == "admin",
                AnalystUser.enabled.is_(True),
            )
        ).all()

        if len(enabled_admins) <= 1:
            raise AccountError(
                "The last enabled administrator cannot be disabled or demoted."
            )

    was_enabled_admin = user.role == "admin" and user.enabled
    loses_admin_access = was_enabled_admin and (
        new_role != "admin" or not new_enabled
    )

    access_changed = (
        user.role != new_role or user.enabled != new_enabled
    )

    user.role = new_role
    user.enabled = new_enabled

    if access_changed:
        revoke_all_user_sessions(db, user.user_id)

    if loses_admin_access:
        from engine.auth.ingestion_service import (
            revoke_all_user_ingestion_tokens,
        )

        revoke_all_user_ingestion_tokens(db, user.user_id)

    db.flush()
    return user


def authenticate_analyst(
    db: Session,
    username: str,
    password: str,
    session_lifetime: timedelta = DEFAULT_SESSION_LIFETIME,
) -> tuple[AnalystUser, str]:
    """Authenticate an analyst and create a new bearer session."""
    try:
        normalized_username = normalize_username(username)
    except ValueError:
        raise AuthenticationError("Invalid username or password.") from None

    if not isinstance(password, str) or not password:
        raise AuthenticationError("Invalid username or password.")

    try:
        if len(password.encode("utf-8")) > 1024:
            raise AuthenticationError("Invalid username or password.")
    except UnicodeEncodeError:
        raise AuthenticationError("Invalid username or password.") from None

    if not isinstance(session_lifetime, timedelta):
        raise ValueError("Session lifetime must be a timedelta.")

    if session_lifetime.total_seconds() <= 0:
        raise ValueError("Session lifetime must be positive.")

    user = db.scalar(
        select(AnalystUser).where(
            AnalystUser.username == normalized_username
        )
    )

    password_hash = user.password_hash if user is not None else None
    password_valid = verify_password_or_dummy(password, password_hash)

    if user is None or not password_valid:
        raise AuthenticationError("Invalid username or password.")

    if not user.enabled:
        raise AuthenticationError("Invalid username or password.")

    now = _utc_now()
    raw_token = generate_session_token()

    session = AnalystSession(
        token_hash=hash_session_token(raw_token),
        user_id=user.user_id,
        created_at=now,
        expires_at=now + session_lifetime,
    )

    user.last_login_at = now

    db.add(session)
    db.flush()

    return user, raw_token


def validate_session(
    db: Session,
    raw_token: str,
) -> AnalystUser:
    """Validate a bearer token and return its enabled analyst account."""
    if not isinstance(raw_token, str) or not raw_token:
        raise AuthenticationError("Invalid or expired session.")

    try:
        token_hash = hash_session_token(raw_token)
    except ValueError:
        raise AuthenticationError("Invalid or expired session.") from None

    session = db.scalar(
        select(AnalystSession).where(
            AnalystSession.token_hash == token_hash
        )
    )

    now = _utc_now()

    if (
        session is None
        or session.revoked_at is not None
        or session.expires_at <= now
    ):
        raise AuthenticationError("Invalid or expired session.")

    user = db.get(AnalystUser, session.user_id)

    if user is None or not user.enabled:
        raise AuthenticationError("Invalid or expired session.")

    session.last_used_at = now
    db.flush()

    return user


def revoke_session(db: Session, raw_token: str) -> bool:
    """Revoke a session. Return False if it is unknown or already revoked."""
    if not isinstance(raw_token, str) or not raw_token:
        return False

    try:
        token_hash = hash_session_token(raw_token)
    except ValueError:
        return False

    session = db.get(AnalystSession, token_hash)

    if session is None or session.revoked_at is not None:
        return False

    session.revoked_at = _utc_now()
    db.flush()

    return True


def revoke_all_user_sessions(db: Session, user_id: str) -> int:
    """Revoke every active session belonging to an analyst."""
    now = _utc_now()

    sessions = db.scalars(
        select(AnalystSession).where(
            AnalystSession.user_id == user_id,
            AnalystSession.revoked_at.is_(None),
        )
    ).all()

    for session in sessions:
        session.revoked_at = now

    db.flush()

    return len(sessions)
