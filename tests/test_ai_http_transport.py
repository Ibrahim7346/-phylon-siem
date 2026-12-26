import asyncio

import httpx
import pytest

from engine.ai.providers.http import (
    AIHTTPTransport,
    AIProviderTransportError,
)


def test_posts_json_and_returns_response_bytes():
    observed = {}

    async def handler(request):
        observed["method"] = request.method
        observed["url"] = str(request.url)
        observed["body"] = request.content
        return httpx.Response(200, content=b'{"ok":true}')

    transport = AIHTTPTransport(
        allowed_hosts={"provider.example"},
        transport=httpx.MockTransport(handler)
    )

    result = asyncio.run(
        transport.post_json(
            "https://provider.example/v1/analyze",
            headers={"authorization": "Bearer test-secret"},
            payload={"message": "hello"},
        )
    )

    assert result == b'{"ok":true}'
    assert observed["method"] == "POST"
    assert observed["body"] == b'{"message":"hello"}'


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://provider.example/analyze",
        "file:///tmp/provider",
        "https://user:pass@provider.example/analyze",
        "https://provider.example/analyze#fragment",
    ],
)
def test_rejects_unsafe_endpoints(endpoint):
    transport = AIHTTPTransport(allowed_hosts={"provider.example"})

    with pytest.raises(ValueError, match="HTTPS"):
        asyncio.run(
            transport.post_json(endpoint, headers={}, payload={})
        )


def test_rejects_oversized_request():
    transport = AIHTTPTransport(allowed_hosts={"provider.example"})

    with pytest.raises(ValueError, match="request exceeds"):
        asyncio.run(
            transport.post_json(
                "https://provider.example/analyze",
                headers={},
                payload={"data": "x" * (512 * 1024)},
            )
        )


def test_rejects_oversized_response():
    async def handler(request):
        return httpx.Response(200, content=b"x" * 20)

    transport = AIHTTPTransport(
        allowed_hosts={"provider.example"},
        max_response_bytes=10,
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(AIProviderTransportError, match="size limit"):
        asyncio.run(
            transport.post_json(
                "https://provider.example/analyze",
                headers={},
                payload={},
            )
        )


def test_non_200_response_does_not_expose_body():
    async def handler(request):
        return httpx.Response(
            500,
            content=b"secret-provider-error-and-token",
        )

    transport = AIHTTPTransport(
        allowed_hosts={"provider.example"},
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(AIProviderTransportError) as exc:
        asyncio.run(
            transport.post_json(
                "https://provider.example/analyze",
                headers={},
                payload={},
            )
        )

    assert "HTTP 500" in str(exc.value)
    assert "secret-provider-error" not in str(exc.value)


def test_redirect_is_not_followed():
    calls = []

    async def handler(request):
        calls.append(str(request.url))
        return httpx.Response(
            302,
            headers={"location": "https://other.example/"},
        )

    transport = AIHTTPTransport(
        allowed_hosts={"provider.example"},
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(AIProviderTransportError, match="HTTP 302"):
        asyncio.run(
            transport.post_json(
                "https://provider.example/analyze",
                headers={},
                payload={},
            )
        )

    assert calls == ["https://provider.example/analyze"]


def test_rejects_unapproved_hostname():
    transport = AIHTTPTransport(
        allowed_hosts={"provider.example"}
    )

    with pytest.raises(ValueError, match="HTTPS"):
        asyncio.run(
            transport.post_json(
                "https://attacker.example/analyze",
                headers={},
                payload={},
            )
        )
