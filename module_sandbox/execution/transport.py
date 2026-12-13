"""Session transport protocol and safe httpx implementation."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

import httpx


@dataclass(frozen=True)
class TransportResult:
    """Response metadata with a capped body sample."""

    status_code: int
    body: bytes
    elapsed_ms: float
    truncated: bool


class Transport(Protocol):
    """A per-plan session, replaceable by an offline fake."""

    def open(self) -> None:
        """Start a fresh plan session."""

    def request(
        self,
        method: str,
        url: str,
        parameter: str,
        value: str,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> TransportResult:
        """Send one request without following redirects."""

    def close(self) -> None:
        """Discard the plan session and cookies."""


class HttpxTransport:
    """Synchronous HTTP session that never follows a redirect."""

    def __init__(
        self,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Initialize with no open network session.

        Args:
            transport: Optional custom httpx transport for offline testing.
            clock: Monotonic clock for enforcing total wall-clock request bounds.

        """
        self._transport = transport
        self._clock = clock
        self._client: httpx.Client | None = None

    def open(self) -> None:
        """Create a fresh cookie jar without environment proxy settings."""
        self.close()
        kwargs: dict[str, Any] = {"trust_env": False, "follow_redirects": False}
        if self._transport is not None:
            kwargs["transport"] = self._transport
        self._client = httpx.Client(**kwargs)

    def request(
        self,
        method: str,
        url: str,
        parameter: str,
        value: str,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> TransportResult:
        """Send one bounded form or query request and stream at most N+1 bytes."""
        if self._client is None:
            raise RuntimeError("transport session is not open")
        if timeout_seconds <= 0:
            raise httpx.ReadTimeout("request timeout budget exhausted")
        options: dict[str, Any] = (
            {"params": {parameter: value}} if method == "GET" else {"data": {parameter: value}}
        )
        started = self._clock()
        with self._client.stream(method, url, timeout=timeout_seconds, **options) as response:
            chunks = bytearray()
            for chunk in response.iter_bytes():
                if self._clock() - started > timeout_seconds:
                    raise httpx.ReadTimeout("response wall-clock timeout exceeded")
                remaining = max_response_bytes + 1 - len(chunks)
                chunks.extend(chunk[:remaining])
                if len(chunks) > max_response_bytes:
                    break
            elapsed = self._clock() - started
            if elapsed > timeout_seconds:
                raise httpx.ReadTimeout("response wall-clock timeout exceeded")
            return TransportResult(
                response.status_code,
                bytes(chunks[:max_response_bytes]),
                max(0.0, elapsed * 1000),
                len(chunks) > max_response_bytes,
            )

    def close(self) -> None:
        """Release connections and plan cookies."""
        if self._client is not None:
            self._client.close()
            self._client = None
