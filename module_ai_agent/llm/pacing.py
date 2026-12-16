"""Shared LLM request pacing, budget enforcement, error classification, and sanitization."""

from __future__ import annotations

import random
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, TextIO

SECRET_SNIPPET_PATTERNS = (
    re.compile(r"AIza[0-9A-Za-z_-]{10,}"),
    re.compile(r"sk-[0-9A-Za-z_-]{10,}"),
    re.compile(r"(?i)(?:bearer\s+|x-api-key[=:\s]+|api[_-]?key[=:\s]+|key=)[^\s,;\"']+"),
)

MARKDOWN_FENCE_PATTERN = re.compile(r"^\s*```(?:json|JSON)?\s*\r?\n?([\s\S]*?)\r?\n?```\s*$")

QUOTA_EXHAUSTED_MARKERS = (
    "insufficient_quota",
    "enforced_spend_limit_reached",
    "credit balance is too low",
    "exceeded your current quota",
    "insufficient balance",
    "quota_exceeded",
)

REFUSAL_MARKERS = (
    "refusal",
    "content_filter",
    "content filter",
    "safety",
    "blocked by",
)

TRANSIENT_STATUS_CODES = frozenset({408, 500, 502, 503, 504, 529})
NON_RETRYABLE_STATUS_CODES = frozenset({400, 401, 402, 403, 404, 422})

TRANSIENT_ERROR_TYPE_NAMES = frozenset(
    {
        "TimeoutError",
        "ConnectTimeout",
        "ReadTimeout",
        "WriteTimeout",
        "PoolTimeout",
        "TimeoutException",
        "ConnectError",
        "ConnectionError",
        "ConnectionResetError",
        "BrokenPipeError",
        "RemoteProtocolError",
        "ReadError",
        "WriteError",
        "NetworkError",
        "APIConnectionError",
        "APITimeoutError",
        "InternalServerError",
        "ServiceUnavailableError",
    }
)


class ProviderError(RuntimeError):
    """A provider failed, refused, or returned invalid structured data."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        """Record error message and whether the failure is transiently retryable."""
        super().__init__(message)
        self.retryable = bool(retryable)


class RequestBudgetExhaustedError(ProviderError):
    """Raised when a run reaches its configured --max-requests ceiling."""


def is_retryable_provider_error(error: ProviderError) -> bool:
    """Return True only for transient retryable ProviderError instances (never budget errors)."""
    if isinstance(error, RequestBudgetExhaustedError):
        return False
    if getattr(error, "retryable", False):
        return True
    return "[retryable=true]" in str(error)


def sanitize_error_message(raw: Any, limit: int = 240) -> str:
    """Return a single-line, secret-free error snippet up to `limit` characters."""
    if not isinstance(raw, str):
        raw = str(raw) if raw is not None else ""
    cleaned = " ".join(raw.split())
    if not cleaned:
        return ""
    for pattern in SECRET_SNIPPET_PATTERNS:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    if len(cleaned) > limit:
        return cleaned[: limit - 3].rstrip() + "..."
    return cleaned


def strip_markdown_fences(text: str) -> str:
    """Strip leading/trailing markdown code fences (e.g. ```json ... ```) from text."""
    stripped = text.strip()
    match = MARKDOWN_FENCE_PATTERN.match(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def _extract_status_code(error: BaseException) -> int | None:
    """Extract an HTTP status code from SDK, httpx, or custom exception objects."""
    for attr in ("status_code", "code"):
        value = getattr(error, attr, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    response = getattr(error, "response", None)
    if response is not None:
        resp_status = getattr(response, "status_code", None)
        if isinstance(resp_status, int) and not isinstance(resp_status, bool):
            return resp_status
    return None


def _extract_retry_after(error: BaseException) -> float | None:
    """Parse numeric or HTTP-date Retry-After header from an error response if present."""
    headers: Any = None
    response = getattr(error, "response", None)
    if response is not None:
        headers = getattr(response, "headers", None)
    if headers is None:
        headers = getattr(error, "headers", None)
    if not headers or not hasattr(headers, "items"):
        return None
    raw_value: str | None = None
    for key, value in headers.items():
        if str(key).lower() == "retry-after":
            raw_value = str(value).strip()
            break
    if not raw_value:
        return None
    try:
        seconds = float(raw_value)
        return max(0.0, seconds)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw_value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        delta = (dt - datetime.now(UTC)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class APIErrorInfo:
    """Structured classification and sanitized representation of an API/SDK error."""

    provider: str
    model: str
    status_code: int | None
    err_type: str
    category: str
    retryable: bool
    retry_after: float | None
    sanitized_message: str
    formatted: str


def classify_and_format_api_error(
    error: BaseException,
    *,
    provider: str,
    model: str,
    log_stream: TextIO | None = None,
) -> APIErrorInfo:
    """Classify any API/SDK/network exception, format it safely, and log to stderr."""
    status_code = _extract_status_code(error)
    retry_after = _extract_retry_after(error)
    err_type = type(error).__name__
    raw_msg = getattr(error, "message", None)
    if not isinstance(raw_msg, str) or not raw_msg.strip():
        raw_msg = str(error)
    sanitized = sanitize_error_message(raw_msg)
    lowered = raw_msg.lower()

    retryable = False
    category = "unknown_error"

    if status_code in {401, 403}:
        category = "auth_error"
        retryable = False
    elif status_code == 402:
        category = "quota_exhausted"
        retryable = False
    elif status_code == 429:
        if any(marker in lowered for marker in QUOTA_EXHAUSTED_MARKERS):
            category = "quota_exhausted"
            retryable = False
        else:
            category = "rate_limit"
            retryable = True
    elif status_code in {400, 404, 422}:
        category = "invalid_request"
        retryable = False
    elif status_code in TRANSIENT_STATUS_CODES:
        category = "server_error"
        retryable = True
    elif status_code is None and (
        isinstance(error, (TimeoutError, ConnectionError))
        or err_type in TRANSIENT_ERROR_TYPE_NAMES
        or (
            err_type == "RateLimitError"
            and not any(marker in lowered for marker in QUOTA_EXHAUSTED_MARKERS)
        )
    ):
        category = "rate_limit" if err_type == "RateLimitError" else "network_error"
        retryable = True
    elif any(marker in lowered for marker in REFUSAL_MARKERS):
        category = "refusal"
        retryable = False
    else:
        category = "unknown_error"
        retryable = False

    status_str = str(status_code) if status_code is not None else "none"
    retryable_str = "true" if retryable else "false"
    msg_part = f" {sanitized}" if sanitized else ""
    formatted = (
        f"[provider={provider}][model={model}][status={status_str}]"
        f"[err_type={err_type}][retryable={retryable_str}]{msg_part}"
    )

    stream = log_stream if log_stream is not None else sys.stderr
    print(f"[M2][APIError] {formatted}", file=stream)

    return APIErrorInfo(
        provider=provider,
        model=model,
        status_code=status_code,
        err_type=err_type,
        category=category,
        retryable=retryable,
        retry_after=retry_after,
        sanitized_message=sanitized,
        formatted=formatted,
    )


def compute_backoff_seconds(
    attempt: int,
    *,
    retry_after: float | None = None,
    base_delay: float = 2.0,
    max_delay: float = 30.0,
    jitter_fn: Callable[[float, float], float] = random.uniform,
) -> float:
    """Compute bounded exponential backoff with jitter, honoring Retry-After if larger."""
    exp_delay = min(max_delay, base_delay * (2.5**attempt))
    jitter = jitter_fn(0.0, min(1.0, exp_delay * 0.25))
    computed = min(max_delay, exp_delay + jitter)
    if retry_after is not None and retry_after > 0.0:
        return min(max_delay, max(retry_after, computed))
    return computed


class RequestPacer:
    """Shared request-interval throttler and hard request-budget enforcer."""

    def __init__(
        self,
        *,
        min_request_interval: float = 0.0,
        max_requests: int = 0,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
        log_stream: TextIO | None = None,
    ) -> None:
        """Configure optional interval throttling and total request cap (0 = disabled)."""
        if min_request_interval < 0:
            raise ValueError("min_request_interval must be >= 0")
        if max_requests < 0:
            raise ValueError("max_requests must be >= 0")
        self.min_request_interval = float(min_request_interval)
        self.max_requests = int(max_requests)
        self._clock = clock
        self._sleep = sleep_fn
        self._log_stream = log_stream
        self.requests_made = 0
        self._last_request_at: float | None = None

    @property
    def is_exhausted(self) -> bool:
        """Return True when a positive max_requests budget has been reached."""
        return self.max_requests > 0 and self.requests_made >= self.max_requests

    @property
    def remaining(self) -> int | None:
        """Return remaining request budget, or None when unlimited."""
        if self.max_requests == 0:
            return None
        return max(0, self.max_requests - self.requests_made)

    def _log(self, message: str) -> None:
        stream = self._log_stream if self._log_stream is not None else sys.stderr
        print(message, file=stream)

    def acquire(self, provider: str, model: str) -> int:
        """Enforce budget and minimum interval before each live request or retry attempt."""
        if self.is_exhausted:
            self._log(
                f"[M2][RateLimit] Request budget exhausted "
                f"(provider={provider}, model={model}, "
                f"req={self.requests_made}/{self.max_requests})"
            )
            raise RequestBudgetExhaustedError(
                f"request_budget_exhausted: reached max_requests={self.max_requests}"
            )

        if self.min_request_interval > 0.0 and self._last_request_at is not None:
            elapsed = self._clock() - self._last_request_at
            wait = self.min_request_interval - elapsed
            if wait > 0.0:
                next_req = self.requests_made + 1
                cap = str(self.max_requests) if self.max_requests > 0 else "unlimited"
                self._log(
                    f"[M2][RateLimit] Sleeping {wait:.2f}s "
                    f"(provider={provider}, model={model}, req={next_req}/{cap})"
                )
                self._sleep(wait)

        self.requests_made += 1
        self._last_request_at = self._clock()
        return self.requests_made

    def sleep_backoff(
        self,
        seconds: float,
        *,
        provider: str,
        model: str,
        attempt: int,
        max_retries: int,
        reason: str,
    ) -> None:
        """Sleep for transient retry backoff and log progress to stderr."""
        if seconds <= 0.0:
            return
        self._log(
            f"[M2][RateLimit] Backoff {seconds:.2f}s before retry {attempt}/{max_retries} "
            f"(provider={provider}, model={model}, reason={reason})"
        )
        self._sleep(seconds)
