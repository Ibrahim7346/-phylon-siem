"""Secure opaque session-token generation and hashing."""

import hashlib
import secrets


def generate_session_token() -> str:
    """Generate a cryptographically secure opaque bearer token."""
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    """Return the SHA-256 hexadecimal digest of a session token."""
    if (
        not isinstance(token, str)
        or len(token) != 43
        or not token.isascii()
        or not all(character.isalnum() or character in "-_" for character in token)
    ):
        raise ValueError("Session token has an invalid format.")

    return hashlib.sha256(token.encode("ascii")).hexdigest()
