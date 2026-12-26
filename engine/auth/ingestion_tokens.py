"""Generation and hashing for dedicated PHYLON event-ingestion tokens."""

import hashlib
import secrets


INGESTION_TOKEN_PREFIX = "phyl_ing_"
INGESTION_TOKEN_SUFFIX_LENGTH = 43
INGESTION_TOKEN_LENGTH = (
    len(INGESTION_TOKEN_PREFIX) + INGESTION_TOKEN_SUFFIX_LENGTH
)


def generate_ingestion_token() -> str:
    """Generate a cryptographically secure event-ingestion credential."""
    return f"{INGESTION_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"


def hash_ingestion_token(token: str) -> str:
    """Return the SHA-256 digest of a correctly formatted ingestion token."""
    if (
        not isinstance(token, str)
        or len(token) != INGESTION_TOKEN_LENGTH
        or not token.startswith(INGESTION_TOKEN_PREFIX)
    ):
        raise ValueError("Ingestion token has an invalid format.")

    suffix = token[len(INGESTION_TOKEN_PREFIX):]

    if (
        not suffix.isascii()
        or not all(
            character.isalnum() or character in "-_"
            for character in suffix
        )
    ):
        raise ValueError("Ingestion token has an invalid format.")

    return hashlib.sha256(token.encode("ascii")).hexdigest()
