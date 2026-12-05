import pytest

from engine.auth.tokens import (
    generate_session_token,
    hash_session_token,
)


def test_generated_session_token_has_expected_format():
    token = generate_session_token()

    assert len(token) == 43
    assert all(
        character.isascii()
        and (character.isalnum() or character in "-_")
        for character in token
    )


def test_generated_session_tokens_are_unique():
    assert generate_session_token() != generate_session_token()


def test_hash_session_token_returns_sha256_hex():
    token = generate_session_token()
    token_hash = hash_session_token(token)

    assert len(token_hash) == 64
    assert all(character in "0123456789abcdef" for character in token_hash)
    assert token_hash != token
    assert hash_session_token(token) == token_hash


@pytest.mark.parametrize(
    "token",
    [
        "",
        None,
        123,
        "short",
        "a" * 44,
        "a" * 42 + "!",
        "é" * 43,
    ],
)
def test_hash_session_token_rejects_malformed_tokens(token):
    with pytest.raises(ValueError):
        hash_session_token(token)
