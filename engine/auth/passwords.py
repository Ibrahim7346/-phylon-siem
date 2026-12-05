"""Password hashing and verification for PHYLON analyst accounts."""

from pwdlib import PasswordHash


_password_hasher = PasswordHash.recommended()

# Used to perform password verification when a username does not exist.
# Generated once at import time so unknown-user attempts incur verification
# cost without requiring a new password hash on every request.
_DUMMY_PASSWORD_HASH = _password_hasher.hash(
    "PHYLON dummy authentication timing check"
)


def hash_password(password: str) -> str:
    """Return a secure password hash."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")

    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against its stored hash."""
    if not isinstance(password, str) or not isinstance(password_hash, str):
        return False

    if not password or not password_hash:
        return False

    return _password_hasher.verify(password, password_hash)


def verify_password_or_dummy(
    password: str,
    password_hash: str | None,
) -> bool:
    """Verify against a real or dummy hash to reduce username timing leaks."""
    if not isinstance(password, str) or not password:
        return False

    if password_hash is None:
        verify_password(password, _DUMMY_PASSWORD_HASH)
        return False

    return verify_password(password, password_hash)
