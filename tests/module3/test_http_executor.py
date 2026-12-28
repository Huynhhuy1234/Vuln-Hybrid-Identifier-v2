"""Offline HTTP observation and transport tests."""

from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from module_sandbox.config.settings import Settings
from module_sandbox.execution.http_executor import execute_task
from module_sandbox.execution.transport import HttpxTransport, TransportResult
from module_sandbox.input.plan_adapter import ExecutionTask, adapt_plan
from module_sandbox.input.plan_loader import load_plans


def tasks() -> list[ExecutionTask]:
    """Load two real-schema synthetic tasks."""
    path = Path(__file__).parent / "fixtures" / "plan_ready.json"
    return adapt_plan(load_plans(path, Settings()).plans[0])


class FakeTransport:
    """Record calls and return a selected result or exception."""

    def __init__(self, result: TransportResult | Exception) -> None:
        """Select a synthetic response or failure."""
        self.result = result
        self.calls: list[tuple[str, str]] = []

    def open(self) -> None:
        """Start synthetic session."""

    def request(
        self,
        method: str,
        url: str,
        parameter: str,
        value: str,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> TransportResult:
        """Record URL and value without a network call."""
        self.calls.append((url, value))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    def close(self) -> None:
        """Close synthetic session."""


class _DripStream(httpx.SyncByteStream):
    """Stream chunks while advancing a synthetic monotonic clock."""

    def __init__(self, chunks: list[bytes], advance: Callable[[], None]) -> None:
        self._chunks = chunks
        self._advance = advance

    def __iter__(self) -> Iterator[bytes]:
        for item in self._chunks:
            self._advance()
            yield item


def test_response_redaction_and_order() -> None:
    """Auth headers, cookies, queries, and JSON secrets are redacted; non-secret markers remain."""
    transport = FakeTransport(TransportResult(500, b"<tag> token=abc", 1.5, False))
    record = execute_task(tasks()[1], "http://127.0.0.1:1234", transport, Settings())
    assert record.status == "completed"
    assert record.response is not None
    assert record.response.status_code == 500
    assert record.response.excerpt == "<tag> token=[REDACTED]"
    assert transport.calls == [("http://127.0.0.1:1234/index.php", "<tag>")]

    rich_body = (
        b"Authorization: Bearer eyJ.secret.jwt\r\n"
        b"Authorization: Basic dXNlcjpwYXNz\r\n"
        b"Cookie: sid=cookie1; auth=cookie2\r\n"
        b'{"token": "json-tok", "password": "pw\'1", "safe": "keep"}\n'
        b"GET /index.php?id=queryleak&x=1 <b>m2-marker</b>"
    )
    rich_record = execute_task(
        tasks()[1],
        "http://127.0.0.1:1234",
        FakeTransport(TransportResult(200, rich_body, 1.0, False)),
        Settings(),
        redact_values=("1", "<b>m2-marker</b>"),
    )
    assert rich_record.response is not None
    excerpt = rich_record.response.excerpt
    for leaked in (
        "eyJ.secret.jwt",
        "dXNlcjpwYXNz",
        "cookie1",
        "cookie2",
        "json-tok",
        "pw'1",
        "queryleak",
    ):
        assert leaked not in excerpt
    assert '"safe": "keep"' in excerpt
    assert "<b>m2-marker</b>" in excerpt


def test_short_baseline_preserves_excerpt_and_post_redaction_clip_sets_truncated() -> None:
    """Short input values do not mangle digits, and post-redaction clipping sets truncated=True."""
    short_task = replace(tasks()[0], value="1")
    body = b"HTTP 500 on line 12: SQL syntax error near '1'"
    record = execute_task(
        short_task,
        "http://127.0.0.1:1234",
        FakeTransport(TransportResult(500, body, 1.0, False)),
        Settings(),
        redact_values=("1",),
    )
    assert record.response is not None
    assert record.response.excerpt == body.decode("utf-8")
    assert record.response.truncated is False

    # Redaction replaces '?a' (2 bytes) with '?[REDACTED]' (11 bytes), expanding past 32 bytes.
    expanding_body = b"GET /a?x /b?y /c?z /d?w"
    clipped = execute_task(
        short_task,
        "http://127.0.0.1:1234",
        FakeTransport(TransportResult(200, expanding_body, 1.0, False)),
        Settings(max_response_bytes=32),
    )
    assert clipped.response is not None
    assert clipped.response.truncated is True
    assert len(clipped.response.excerpt.encode("utf-8")) <= 32


@pytest.mark.parametrize(
    ("result", "expected_status", "reason"),
    [
        (httpx.ReadTimeout("late"), "failed", "request_timeout"),
        (httpx.DecodingError("bad gzip"), "failed", "transport_error"),
        (TransportResult(999, b"weird", 1, False), "failed", "transport_error"),
        (TransportResult(302, b"", 1, False), "blocked", "redirect_blocked"),
    ],
)
def test_timeout_decoding_invalid_status_and_redirect(
    result: TransportResult | Exception,
    expected_status: str,
    reason: str,
) -> None:
    """Timeouts, decode errors, bad HTTP codes, and redirects never count as completed."""
    record = execute_task(tasks()[0], "http://127.0.0.1:1234", FakeTransport(result), Settings())
    assert record.status == expected_status
    assert record.reason_code == reason
    assert record.response is None


@pytest.mark.parametrize(
    ("base_url", "route"),
    [
        ("http://evil.invalid", "/index.php"),
        ("http://user@127.0.0.1:1234", "/index.php"),
        ("http://127.0.0.1:1234", "@evil.invalid/x"),
        ("http://127.0.0.1:1234", "//evil.invalid/x"),
        ("http://127.0.0.1:1234", "/index.php?extra=1"),
    ],
)
def test_foreign_endpoint_and_unsafe_task_path_blocked(
    base_url: str,
    route: str,
) -> None:
    """Compromised base_url values or unvalidated task paths fail closed."""
    bad_task = replace(tasks()[0], path=route)
    with pytest.raises(ValueError):
        execute_task(
            bad_task,
            base_url,
            FakeTransport(TransportResult(200, b"", 1, False)),
            Settings(),
        )


def test_httpx_open_flags_bounded_stream_and_session_reset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """HttpxTransport.open() disables env proxies/redirects and resets cookies per plan."""
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    seen_cookies: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_cookies.append(request.headers.get("cookie"))
        if len(seen_cookies) == 1:
            return httpx.Response(
                200,
                content=b"A" * 5000,
                headers={"set-cookie": "sid=synthetic"},
            )
        if request.url.params.get("id") == "redir":
            return httpx.Response(302, headers={"location": "http://evil.invalid/"})
        return httpx.Response(200, content=b"ok")

    transport = HttpxTransport(transport=httpx.MockTransport(handler))
    with pytest.raises(RuntimeError, match="not open"):
        transport.request("GET", "http://127.0.0.1:1234/index.php", "id", "x", 1.0, 100)

    transport.open()
    try:
        assert transport._client is not None
        assert transport._client._trust_env is False
        assert transport._client.follow_redirects is False

        first = transport.request("GET", "http://127.0.0.1:1234/index.php", "id", "x", 1.0, 100)
        assert len(first.body) == 100
        assert first.truncated is True

        redir = transport.request(
            "GET",
            "http://127.0.0.1:1234/index.php",
            "id",
            "redir",
            1.0,
            100,
        )
        assert redir.status_code == 302

        transport.open()
        transport.request("GET", "http://127.0.0.1:1234/index.php", "id", "z", 1.0, 100)
        assert seen_cookies == [None, "sid=synthetic", None]
    finally:
        transport.close()


def test_slow_drip_response_enforces_wall_clock_timeout() -> None:
    """Chunk-by-chunk trickle exceeding total timeout raises request_timeout."""
    now = 0.0

    def fake_clock() -> float:
        return now

    def advance() -> None:
        nonlocal now
        now += 2.0

    def drip_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_DripStream([b"a", b"b", b"c"], advance))

    transport = HttpxTransport(
        transport=httpx.MockTransport(drip_handler),
        clock=fake_clock,
    )
    transport.open()
    try:
        record = execute_task(tasks()[0], "http://127.0.0.1:1234", transport, Settings())
        assert record.status == "failed"
        assert record.reason_code == "request_timeout"
        assert record.transport_error == "timeout"
    finally:
        transport.close()


def test_multi_param_and_content_type_sanitization() -> None:
    """Multi-parameter tasks forward extra params and capture sanitized content_type."""
    seen_queries: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_queries.append(dict(request.url.params))
        return httpx.Response(
            200,
            content=b"<div>ok</div>",
            headers={"Content-Type": "text/html; charset=utf-8"},
        )

    transport = HttpxTransport(transport=httpx.MockTransport(handler))
    multi_task = replace(
        tasks()[0],
        inputs=(("action", "collaps_cat"), ("id", "123")),
    )
    transport.open()
    try:
        record = execute_task(multi_task, "http://127.0.0.1:1234", transport, Settings())
        assert record.status == "completed"
        assert record.response is not None
        assert record.response.content_type == "text/html; charset=utf-8"
        assert seen_queries == [{"action": "collaps_cat", "id": "123"}]
    finally:
        transport.close()
