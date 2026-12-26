import asyncio

import pytest

from api.security.request_body_limit import RequestBodyLimitMiddleware


MAX_BYTES = 1024


def run_asgi(app, *, path="/api/v1/events", method="POST",
             headers=None, messages=None):
    received = []
    sent = []
    queue = list(messages or [])

    async def receive():
        if queue:
            return queue.pop(0)
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": headers or [],
        "server": ("testserver", 80),
        "client": ("127.0.0.1", 12345),
    }

    async def app_scope():
        async def downstream(scope, receive, send):
            received.append(await receive())
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [],
            })
            await send({
                "type": "http.response.body",
                "body": b"ok",
            })

        middleware = RequestBodyLimitMiddleware(
            downstream,
            max_bytes=MAX_BYTES,
        )
        await middleware(scope, receive, send)

    asyncio.run(app_scope())
    return sent, received


def request_messages(*chunks):
    return [
        {
            "type": "http.request",
            "body": chunk,
            "more_body": index < len(chunks) - 1,
        }
        for index, chunk in enumerate(chunks)
    ]


def test_rejects_declared_content_length_over_limit():
    sent, received = run_asgi(
        lambda *args: None,
        headers=[(b"content-length", str(MAX_BYTES + 1).encode())],
        messages=[],
    )

    assert sent[0]["status"] == 413
    assert b"".join(
        message.get("body", b"") for message in sent
    ) == b'{"detail": "Request body too large."}'
    assert received == []


def test_rejects_chunked_body_over_limit_without_content_length():
    sent, received = run_asgi(
        lambda *args: None,
        messages=request_messages(b"a" * 600, b"b" * 500),
    )

    assert sent[0]["status"] == 413
    assert received == []


def test_accepts_body_exactly_at_limit():
    sent, received = run_asgi(
        lambda *args: None,
        messages=request_messages(b"a" * MAX_BYTES),
    )

    assert sent[0]["status"] == 200
    assert received[0]["body"] == b"a" * MAX_BYTES


def test_other_paths_are_not_limited():
    sent, received = run_asgi(
        lambda *args: None,
        path="/health",
        messages=request_messages(b"a" * (MAX_BYTES + 1)),
    )

    assert sent[0]["status"] == 200
    assert received[0]["body"] == b"a" * (MAX_BYTES + 1)


@pytest.mark.parametrize("invalid", [0, -1, True, 1.5, "1024"])
def test_rejects_invalid_limit_configuration(invalid):
    with pytest.raises(ValueError):
        RequestBodyLimitMiddleware(
            lambda *args: None,
            max_bytes=invalid,
        )
