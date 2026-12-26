"""Process-local sliding-window limits for HTTP event ingestion."""

from collections import deque
from math import ceil
from threading import Lock
import time


class IngestionRateLimiter:
    """Limit ingestion requests and event volume by token and source IP."""

    def __init__(
        self,
        *,
        window_seconds: int = 60,
        token_request_limit: int = 60,
        token_event_limit: int = 3000,
        ip_request_limit: int = 120,
        ip_event_limit: int = 6000,
        clock=time.monotonic,
    ):
        limits = (
            window_seconds,
            token_request_limit,
            token_event_limit,
            ip_request_limit,
            ip_event_limit,
        )
        if any(
            isinstance(value, bool)
            or not isinstance(value, int)
            or value <= 0
            for value in limits
        ):
            raise ValueError("Rate-limit settings must be positive integers.")

        self.window_seconds = window_seconds
        self.token_request_limit = token_request_limit
        self.token_event_limit = token_event_limit
        self.ip_request_limit = ip_request_limit
        self.ip_event_limit = ip_event_limit
        self._clock = clock
        self._tokens = {}
        self._ips = {}
        self._lock = Lock()
        self._last_cleanup = self._clock()

    def _prune(self, attempts: deque, now: float) -> None:
        cutoff = now - self.window_seconds
        while attempts and attempts[0][0] <= cutoff:
            attempts.popleft()

    def _retry_after(
        self,
        attempts: deque,
        now: float,
        *,
        event_limit: int,
        request_limit: int,
        new_event_count: int,
    ) -> int | None:
        request_count = len(attempts)
        event_count = sum(count for _, count in attempts)

        if (
            request_count + 1 <= request_limit
            and event_count + new_event_count <= event_limit
        ):
            return None

        remaining_requests = request_count
        remaining_events = event_count
        for timestamp, count in attempts:
            remaining_requests -= 1
            remaining_events -= count
            if (
                remaining_requests + 1 <= request_limit
                and remaining_events + new_event_count <= event_limit
            ):
                return max(
                    1,
                    ceil(timestamp + self.window_seconds - now),
                )

        return max(
            1,
            ceil(attempts[0][0] + self.window_seconds - now),
        )

    def _cleanup(self, now: float) -> None:
        if now - self._last_cleanup < self.window_seconds:
            return

        for entries in (self._tokens, self._ips):
            for key, attempts in list(entries.items()):
                self._prune(attempts, now)
                if not attempts:
                    del entries[key]

        self._last_cleanup = now

    def allow(
        self,
        token_id: str,
        ip_address: str,
        event_count: int,
    ) -> int | None:
        """Record an allowed batch or return Retry-After seconds."""
        if (
            not isinstance(token_id, str)
            or not token_id
            or not isinstance(ip_address, str)
            or not ip_address
            or isinstance(event_count, bool)
            or not isinstance(event_count, int)
            or event_count <= 0
        ):
            raise ValueError("Invalid ingestion rate-limit input.")

        now = self._clock()

        with self._lock:
            self._cleanup(now)

            token_attempts = self._tokens.setdefault(
                token_id, deque()
            )
            ip_attempts = self._ips.setdefault(
                ip_address, deque()
            )

            self._prune(token_attempts, now)
            self._prune(ip_attempts, now)

            retry_values = [
                self._retry_after(
                    token_attempts,
                    now,
                    event_limit=self.token_event_limit,
                    request_limit=self.token_request_limit,
                    new_event_count=event_count,
                ),
                self._retry_after(
                    ip_attempts,
                    now,
                    event_limit=self.ip_event_limit,
                    request_limit=self.ip_request_limit,
                    new_event_count=event_count,
                ),
            ]
            retry_values = [
                value for value in retry_values if value is not None
            ]

            if retry_values:
                return max(retry_values)

            token_attempts.append((now, event_count))
            ip_attempts.append((now, event_count))

        return None
