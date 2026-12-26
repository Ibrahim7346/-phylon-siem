"""Lifecycle and validation services for event-ingestion credentials."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from engine.auth.ingestion_tokens import (
    generate_ingestion_token,
    hash_ingestion_token,
)
from engine.database.models import AnalystUser, IngestionToken


DEFAULT_INGESTION_TOKEN_LIFETIME_DAYS = 90
MAX_INGESTION_TOKEN_LIFETIME_DAYS = 365


class IngestionTokenError(Exception):
    """Raised when an ingestion credential is invalid or unavailable."""


class IngestionTokenManagementError(Exception):
    """Raised when an ingestion-token management operation is invalid."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def create_ingestion_token(
    db: Session,
    *,
    label: str,
    created_by_user_id: str,
    expires_in_days: int = DEFAULT_INGESTION_TOKEN_LIFETIME_DAYS,
) -> tuple[IngestionToken, str]:
    """Create a token for an enabled administrator and return its secret once."""
    if not isinstance(label, str):
        raise ValueError("Token label must be a string.")

    normalized_label = label.strip()

    if not normalized_label or len(normalized_label) > 100:
        raise ValueError("Token label must contain 1 to 100 characters.")

    if (
        isinstance(expires_in_days, bool)
        or not isinstance(expires_in_days, int)
        or not 1 <= expires_in_days <= MAX_INGESTION_TOKEN_LIFETIME_DAYS
    ):
        raise ValueError("Token lifetime must be between 1 and 365 days.")

    creator = db.get(AnalystUser, created_by_user_id)

    if creator is None or not creator.enabled or creator.role != "admin":
        raise IngestionTokenManagementError(
            "An enabled administrator is required."
        )

    now = _utc_now()
    raw_token = generate_ingestion_token()

    token = IngestionToken(
        label=normalized_label,
        token_hash=hash_ingestion_token(raw_token),
        created_by_user_id=creator.user_id,
        created_at=now,
        expires_at=now + timedelta(days=expires_in_days),
    )

    db.add(token)
    db.flush()

    return token, raw_token


def list_ingestion_tokens(db: Session) -> list[IngestionToken]:
    """List token metadata without exposing credential material."""
    return db.scalars(
        select(IngestionToken).order_by(
            IngestionToken.created_at.desc(),
            IngestionToken.token_id,
        )
    ).all()


def revoke_ingestion_token(db: Session, token_id: str) -> bool:
    """Revoke one active token. Return False if it is missing or inactive."""
    token = db.get(IngestionToken, token_id)

    if token is None or token.revoked_at is not None:
        return False

    token.revoked_at = _utc_now()
    db.flush()

    return True


def revoke_all_user_ingestion_tokens(
    db: Session,
    user_id: str,
) -> int:
    """Revoke every active ingestion token issued by an administrator."""
    now = _utc_now()

    tokens = db.scalars(
        select(IngestionToken).where(
            IngestionToken.created_by_user_id == user_id,
            IngestionToken.revoked_at.is_(None),
        )
    ).all()

    for token in tokens:
        token.revoked_at = now

    db.flush()

    return len(tokens)


def validate_ingestion_token(
    db: Session,
    raw_token: str,
) -> IngestionToken:
    """Validate a credential and return its active token record."""
    try:
        token_hash = hash_ingestion_token(raw_token)
    except ValueError:
        raise IngestionTokenError(
            "Invalid or expired ingestion credential."
        ) from None

    token = db.scalar(
        select(IngestionToken).where(
            IngestionToken.token_hash == token_hash
        )
    )

    now = _utc_now()

    if (
        token is None
        or token.revoked_at is not None
        or token.expires_at <= now
    ):
        raise IngestionTokenError(
            "Invalid or expired ingestion credential."
        )

    creator = db.get(AnalystUser, token.created_by_user_id)

    if creator is None or not creator.enabled or creator.role != "admin":
        raise IngestionTokenError(
            "Invalid or expired ingestion credential."
        )

    token.last_used_at = now
    db.flush()

    return token
