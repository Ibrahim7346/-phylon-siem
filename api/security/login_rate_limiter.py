"""In-memory rate limiting for analyst login attempts."""

from collections import deque
from math import ceil
from threading import Lock
import time


class LoginRateLimiter:
    """Track failed login attempts by source IP and IP/username pair."""

    def __init__(
        self,
        *,
        window_seconds: int = 300,
        ip_limit: int = 10,
        pair_limit: int = 5,
        clock=time.monotonic,
    ):
        if window_seconds <= 0 or ip_limit <= 0 or pair_limit <= 0:
            raise ValueError("Rate-limit settings must be positive.")

        self.window_seconds = window_seconds
        self.ip_limit = ip_limit
        self.pair_limit = pair_limit
        self._clock = clock
        self._ip_failures = {}
        self._pair_failures = {}
        self._lock = Lock()
        self._last_cleanup = self._clock()

    def _prune(self, attempts: deque, now: float) -> None:
        cutoff = now - self.window_seconds

        while attempts and attempts[0] <= cutoff:
            attempts.popleft()

    def _cleanup_expired(self, now: float) -> None:
        """Periodically remove expired tracking entries."""
        if now - self._last_cleanup < 60:
            return

        for entries in (self._ip_failures, self._pair_failures):
            for key, attempts in list(entries.items()):
                self._prune(attempts, now)
                if not attempts:
                    del entries[key]

        self._last_cleanup = now

    def _retry_after(self, attempts: deque, now: float) -> int:
        if not attempts:
            return 0

        return max(
            1,
            ceil(attempts[0] + self.window_seconds - now),
        )

    def retry_after(self, ip_address: str, username: str) -> int | None:
        """Return remaining throttle seconds, or None if not limited."""
        normalized_username = username.strip().lower()
        now = self._clock()

        with self._lock:
            self._cleanup_expired(now)
            ip_attempts = self._ip_failures.get(ip_address, deque())
            pair_attempts = self._pair_failures.get(
                (ip_address, normalized_username),
                deque(),
            )

            self._prune(ip_attempts, now)
            self._prune(pair_attempts, now)

            if len(ip_attempts) >= self.ip_limit:
                return self._retry_after(ip_attempts, now)

            if len(pair_attempts) >= self.pair_limit:
                return self._retry_after(pair_attempts, now)

        return None

    def record_failure(self, ip_address: str, username: str) -> None:
        """Record one failed login attempt."""
        normalized_username = username.strip().lower()
        now = self._clock()

        with self._lock:
            self._cleanup_expired(now)
            ip_attempts = self._ip_failures.setdefault(
                ip_address, deque()
            )
            pair_attempts = self._pair_failures.setdefault(
                (ip_address, normalized_username), deque()
            )

            self._prune(ip_attempts, now)
            self._prune(pair_attempts, now)

            ip_attempts.append(now)
            pair_attempts.append(now)

    def record_success(self, ip_address: str, username: str) -> None:
        """Clear failures for this IP/username pair after successful login."""
        normalized_username = username.strip().lower()

        with self._lock:
            self._pair_failures.pop(
                (ip_address, normalized_username),
                None,
            )
