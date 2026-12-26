"""Bound HTTP request bodies on selected API endpoints."""

import json

from starlette.types import ASGIApp, Receive, Scope, Send


class RequestBodyLimitMiddleware:
    """Enforce a request-body limit without unbounded buffering."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_bytes: int = 2 * 1024 * 1024,
        limited_path: str = "/api/v1/events",
        limited_method: str = "POST",
    ):
        if (
            isinstance(max_bytes, bool)
            or not isinstance(max_bytes, int)
            or max_bytes <= 0
        ):
            raise ValueError("max_bytes must be a positive integer.")

        self.app = app
        self.max_bytes = max_bytes
        self.limited_path = limited_path
        self.limited_method = limited_method.upper()

    async def _reject(self, scope: Scope, send: Send) -> None:
        body = json.dumps(
            {"detail": "Request body too large."}
        ).encode("utf-8")

        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"no-referrer"),
            (
                b"permissions-policy",
                b"camera=(), microphone=(), geolocation=()",
            ),
            (b"cache-control", b"no-store"),
        ]

        await send({
            "type": "http.response.start",
            "status": 413,
            "headers": headers,
        })
        await send({
            "type": "http.response.body",
            "body": body,
        })

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        if (
            scope["type"] != "http"
            or scope.get("method") != self.limited_method
            or scope.get("path") != self.limited_path
        ):
            await self.app(scope, receive, send)
            return

        content_lengths = [
            value
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]

        if content_lengths:
            try:
                declared_length = int(content_lengths[0])
            except (TypeError, ValueError):
                declared_length = None

            if declared_length is not None and declared_length > self.max_bytes:
                await self._reject(scope, send)
                return

        body = bytearray()

        while True:
            message = await receive()

            if message["type"] == "http.disconnect":
                return

            if message["type"] != "http.request":
                continue

            chunk = message.get("body", b"")

            if len(body) + len(chunk) > self.max_bytes:
                await self._reject(scope, send)
                return

            body.extend(chunk)

            if not message.get("more_body", False):
                break

        body_bytes = bytes(body)
        body_sent = False

        async def replay_receive():
            nonlocal body_sent

            if not body_sent:
                body_sent = True
                return {
                    "type": "http.request",
                    "body": body_bytes,
                    "more_body": False,
                }

            return await receive()

        await self.app(scope, replay_receive, send)
