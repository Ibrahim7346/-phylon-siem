import pytest

from api.security.login_rate_limiter import LoginRateLimiter


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def limiter(clock):
    return LoginRateLimiter(clock=clock)


def test_pair_limit_blocks_after_five_failures(limiter):
    for _ in range(5):
        limiter.record_failure("192.0.2.1", "analyst")

    assert limiter.retry_after("192.0.2.1", "analyst") == 300


def test_ip_limit_blocks_after_ten_failures(limiter):
    for index in range(10):
        limiter.record_failure("192.0.2.1", f"user{index}")

    assert limiter.retry_after("192.0.2.1", "another-user") == 300


def test_limits_are_scoped_to_ip_and_username(limiter):
    for _ in range(5):
        limiter.record_failure("192.0.2.1", "analyst")

    assert limiter.retry_after("192.0.2.1", "analyst") == 300
    assert limiter.retry_after("192.0.2.1", "another-user") is None
    assert limiter.retry_after("192.0.2.2", "analyst") is None


def test_success_clears_pair_failures_but_retains_ip_failures(limiter):
    for _ in range(5):
        limiter.record_failure("192.0.2.1", "analyst")

    limiter.record_success("192.0.2.1", "ANALYST")

    assert limiter.retry_after("192.0.2.1", "analyst") is None

    for index in range(5):
        limiter.record_failure("192.0.2.1", f"user{index}")

    assert limiter.retry_after("192.0.2.1", "another-user") == 300


def test_attempts_expire_after_the_window(limiter, clock):
    for _ in range(5):
        limiter.record_failure("192.0.2.1", "analyst")

    clock.advance(300)

    assert limiter.retry_after("192.0.2.1", "analyst") is None


@pytest.mark.parametrize(
    ("settings", "message"),
    [
        ({"window_seconds": 0}, "Rate-limit settings must be positive."),
        ({"ip_limit": 0}, "Rate-limit settings must be positive."),
        ({"pair_limit": 0}, "Rate-limit settings must be positive."),
    ],
)
def test_invalid_settings_are_rejected(settings, message):
    with pytest.raises(ValueError, match=message):
        LoginRateLimiter(**settings)
