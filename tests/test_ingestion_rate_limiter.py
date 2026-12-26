import pytest

from api.security.ingestion_rate_limiter import IngestionRateLimiter


def make_limiter(clock, **overrides):
    settings = {
        "window_seconds": 60,
        "token_request_limit": 2,
        "token_event_limit": 5,
        "ip_request_limit": 3,
        "ip_event_limit": 10,
        "clock": lambda: clock[0],
    }
    settings.update(overrides)
    return IngestionRateLimiter(**settings)


def test_token_request_limit():
    clock = [100.0]
    limiter = make_limiter(clock)

    assert limiter.allow("token-a", "ip-a", 1) is None
    assert limiter.allow("token-a", "ip-a", 1) is None
    assert limiter.allow("token-a", "ip-a", 1) == 60


def test_token_event_volume_limit():
    clock = [100.0]
    limiter = make_limiter(clock)

    assert limiter.allow("token-a", "ip-a", 3) is None
    assert limiter.allow("token-a", "ip-a", 2) is None
    assert limiter.allow("token-a", "ip-a", 1) == 60


def test_ip_request_limit_applies_across_tokens():
    clock = [100.0]
    limiter = make_limiter(clock, ip_request_limit=2)

    assert limiter.allow("token-a", "ip-a", 1) is None
    assert limiter.allow("token-b", "ip-a", 1) is None
    assert limiter.allow("token-c", "ip-a", 1) == 60


def test_ip_event_limit_applies_across_tokens():
    clock = [100.0]
    limiter = make_limiter(clock, ip_event_limit=5)

    assert limiter.allow("token-a", "ip-a", 3) is None
    assert limiter.allow("token-b", "ip-a", 2) is None
    assert limiter.allow("token-c", "ip-a", 1) == 60


def test_sliding_window_expires_old_attempts():
    clock = [100.0]
    limiter = make_limiter(clock, token_request_limit=1)

    assert limiter.allow("token-a", "ip-a", 1) is None
    assert limiter.allow("token-a", "ip-a", 1) == 60

    clock[0] += 60
    assert limiter.allow("token-a", "ip-a", 1) is None


def test_retry_after_tracks_oldest_attempt_needed():
    clock = [100.0]
    limiter = make_limiter(
        clock,
        token_request_limit=2,
        token_event_limit=10,
    )

    assert limiter.allow("token-a", "ip-a", 2) is None
    clock[0] += 10
    assert limiter.allow("token-a", "ip-a", 2) is None
    assert limiter.allow("token-a", "ip-a", 1) == 50


@pytest.mark.parametrize(
    ("token_id", "ip_address", "event_count"),
    [
        ("", "ip-a", 1),
        ("token-a", "", 1),
        ("token-a", "ip-a", 0),
        ("token-a", "ip-a", -1),
        ("token-a", "ip-a", True),
        (None, "ip-a", 1),
        ("token-a", None, 1),
    ],
)
def test_invalid_inputs_are_rejected(token_id, ip_address, event_count):
    limiter = IngestionRateLimiter()

    with pytest.raises(ValueError):
        limiter.allow(token_id, ip_address, event_count)


@pytest.mark.parametrize(
    "setting",
    [
        "window_seconds",
        "token_request_limit",
        "token_event_limit",
        "ip_request_limit",
        "ip_event_limit",
    ],
)
def test_non_positive_settings_are_rejected(setting):
    with pytest.raises(ValueError):
        IngestionRateLimiter(**{setting: 0})
