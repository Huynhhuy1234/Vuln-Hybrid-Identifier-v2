"""Capture bounded application log tails without secret values."""

from __future__ import annotations

import hashlib
import inspect
import re
from collections.abc import Sequence
from datetime import datetime
from urllib.parse import quote, quote_plus

from module_sandbox.config.settings import Settings
from module_sandbox.input.plan_adapter import ExecutionTask
from module_sandbox.sandbox.runtime import SandboxRuntime
from module_sandbox.schemas.contracts import EvidenceItem

JSON_SECRET_PATTERN = re.compile(
    r"(?i)(([\"'])(?:(?:proxy-)?authorization|set-cookie|cookie|api[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|client[_-]?secret|secret|token|"
    r"password|passwd|pwd|session(?:[_-]?id)?|phpsessid)\2\s*:\s*([\"']))"
    r"(?:(?!\3).)*(\3)"
)
HEADER_SECRET_PATTERN = re.compile(
    r"(?i)(\b(?:(?:proxy-)?authorization|set-cookie|cookie)\s*:\s*)[^\r\n]+"
)
SECRET_PATTERN = re.compile(
    r"(?i)(\b(?:(?:proxy-)?authorization|cookie|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|client[_-]?secret|secret|token|password|passwd|pwd|"
    r"session(?:[_-]?id)?|phpsessid)\s*[:=]\s*)(?!\[REDACTED\])[^\s&\"',;}\]]+"
)
QUERY_PATTERN = re.compile(r"(?<!<)\?[^\s\"'<>]+")
CONTROL_PATTERN = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def redact_observation(
    text: str,
    values: Sequence[str] = (),
    *,
    strip_control: bool = False,
    redact_values: bool = True,
) -> str:
    """Redact query strings, auth headers, cookies, secrets, and optional payload values.

    Args:
        text: Decoded HTTP response or application log text.
        values: Raw payload values sent during the current run.
        strip_control: Replace non-whitespace control bytes with ``?``.
        redact_values: When True (e.g., application logs), redact raw/encoded payload values.
            Set False for HTTP response excerpts so non-secret baseline/probe inputs do not
            corrupt weak-signal observations.

    """
    sanitized = QUERY_PATTERN.sub("?[REDACTED]", text)
    if redact_values:
        unique_values = sorted({item for item in values if item}, key=len, reverse=True)
        for item in unique_values:
            strict_pct = "".join(
                ch if ch.isalnum() else f"%{ch.encode('utf-8').hex().upper()}" for ch in item
            )
            for encoded in dict.fromkeys((quote(item, safe=""), quote_plus(item), strict_pct)):
                if encoded and encoded != item:
                    sanitized = re.sub(
                        re.escape(encoded),
                        "[REDACTED]",
                        sanitized,
                        flags=re.IGNORECASE,
                    )
            sanitized = sanitized.replace(item, "[REDACTED]")
    sanitized = JSON_SECRET_PATTERN.sub(r"\1[REDACTED]\4", sanitized)
    sanitized = HEADER_SECRET_PATTERN.sub(r"\1[REDACTED]", sanitized)
    sanitized = SECRET_PATTERN.sub(r"\1[REDACTED]", sanitized)
    if strip_control:
        sanitized = CONTROL_PATTERN.sub("?", sanitized)
    return sanitized


def collect_log(
    runtime: SandboxRuntime,
    task: ExecutionTask,
    settings: Settings,
    redact_values: Sequence[str] = (),
    *,
    since: datetime | int | None = None,
) -> EvidenceItem | None:
    """Collect a short, sanitized log artifact for one completed request.

    Args:
        runtime: Owned sandbox.
        task: Request whose logs are captured.
        settings: Log size limit.
        redact_values: Previously sent input values in the current run.
        since: Optional lower timestamp bound to scope container logs to this request.

    """
    # Ask for one extra byte to preserve an honest truncation flag.
    sig = inspect.signature(runtime.logs)
    if since is not None and "since" in sig.parameters:
        raw = runtime.logs(settings.max_log_bytes + 1, since=since)
    else:
        raw = runtime.logs(settings.max_log_bytes + 1)
    if not raw:
        return None
    truncated = len(raw) > settings.max_log_bytes
    decoded = raw[-settings.max_log_bytes :].decode("utf-8", errors="replace")
    decoded = redact_observation(
        decoded,
        (*redact_values, task.value),
        strip_control=True,
    )
    identity = f"{task.plan_id}\0{task.test_id}\0{task.sequence_index}".encode()
    evidence_id = "LOG-" + hashlib.sha256(identity).hexdigest()[:16].upper()
    return EvidenceItem(
        evidence_id=evidence_id,
        kind="application_log",
        excerpt=decoded,
        truncated=truncated,
    )
