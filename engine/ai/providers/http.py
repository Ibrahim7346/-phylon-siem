"""Bounded HTTPS transport for external AI providers."""

import json
from typing import Any
from urllib.parse import urlsplit

import httpx


MAX_PROVIDER_REQUEST_BYTES = 512 * 1024
MAX_PROVIDER_RESPONSE_BYTES = 256 * 1024


class AIProviderTransportError(RuntimeError):
    """Safe provider transport failure without sensitive response content."""


class AIHTTPTransport:
    """Send bounded JSON requests to trusted HTTPS provider endpoints."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 30,
        max_response_bytes: int = MAX_PROVIDER_RESPONSE_BYTES,
        allowed_hosts: set[str],
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        if timeout_seconds <= 0:
            raise ValueError("Timeout must be positive.")
        if max_response_bytes <= 0:
            raise ValueError("Response limit must be positive.")

        if not allowed_hosts or any(
            not isinstance(host, str) or not host.strip()
            for host in allowed_hosts
        ):
            raise ValueError("At least one allowed provider host is required.")

        self.allowed_hosts = frozenset(
            host.strip().lower() for host in allowed_hosts
        )
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self.transport = transport

    async def post_json(
        self,
        endpoint: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> bytes:
        parsed = urlsplit(endpoint)

        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
            or parsed.hostname.lower() not in self.allowed_hosts
            or parsed.port not in (None, 443)
        ):
            raise ValueError("Provider endpoint must be a valid HTTPS URL.")

        try:
            request_body = json.dumps(
                payload,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        except (TypeError, ValueError):
            raise ValueError("Provider request is not valid JSON.") from None

        if len(request_body) > MAX_PROVIDER_REQUEST_BYTES:
            raise ValueError("Provider request exceeds the size limit.")

        try:
            async with httpx.AsyncClient(
                verify=True,
                transport=self.transport,
                follow_redirects=False,
                trust_env=False,
                timeout=httpx.Timeout(self.timeout_seconds),
                limits=httpx.Limits(
                    max_connections=5,
                    max_keepalive_connections=2,
                ),
            ) as client:
                async with client.stream(
                    "POST",
                    endpoint,
                    headers=headers,
                    content=request_body,
                ) as response:
                    if response.status_code != 200:
                        raise AIProviderTransportError(
                            f"Provider returned HTTP {response.status_code}."
                        )

                    body = bytearray()

                    async for chunk in response.aiter_bytes():
                        if len(body) + len(chunk) > self.max_response_bytes:
                            raise AIProviderTransportError(
                                "Provider response exceeds the size limit."
                            )
                        body.extend(chunk)

                    return bytes(body)

        except AIProviderTransportError:
            raise
        except httpx.HTTPError as exc:
            raise AIProviderTransportError(
                f"Provider transport failed ({type(exc).__name__})."
            ) from None
