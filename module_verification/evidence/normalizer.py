"""Immutable, bounded observations preserving missing and truncated data."""

from __future__ import annotations

import re
from dataclasses import dataclass

from module_sandbox.schemas.contracts import EvidenceItem, ExecutionRecord

_AUTH_SECRET = re.compile(
    r"(?i)(\bauthorization\s*[:=]\s*)(?:(?:bearer|basic|digest|token)\s+)?[^\s&\"';,]+"
)
_COOKIE_SECRET = re.compile(
    r"(?i)(\b(?:set-)?cookie\s*[:=]\s*)[^\s&\"';]+"
    r"(?:\s*;\s*[A-Za-z0-9_.-]+(?:\s*=\s*[^\s&\"';]+)?)*"
)
_BEARER_SECRET = re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_KV_SECRET = re.compile(
    r"(?i)([\"']?\b(?:api[_-]?key|[a-z0-9_]*token|[a-z0-9_]*secret|password|passwd)\b"
    r"[\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s&\"',;}]+)"
)
_QUERY = re.compile(r"(?:^|(?<=[A-Za-z0-9._/-]))\?[^\s\"'<>]+")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
MAX_EXCERPT = 512


def _sanitize_bounded(value: str, limit: int = MAX_EXCERPT) -> tuple[str, bool]:
    cleaned = _CONTROL.sub("?", _QUERY.sub("?[REDACTED]", value))
    cleaned = _AUTH_SECRET.sub(r"\1[REDACTED]", cleaned)
    cleaned = _COOKIE_SECRET.sub(r"\1[REDACTED]", cleaned)
    cleaned = _BEARER_SECRET.sub(r"\1[REDACTED]", cleaned)
    cleaned = _KV_SECRET.sub(r"\1[REDACTED]", cleaned)
    return cleaned[:limit], len(cleaned) > limit


def sanitize_text(value: str, limit: int = MAX_EXCERPT) -> str:
    """Redact common secrets and bound hostile upstream text."""
    return _sanitize_bounded(value, limit)[0]


@dataclass(frozen=True)
class Observation:
    """One normalized HTTP record and its linked log snippets."""

    plan_id: str
    candidate_id: str
    test_id: str | None
    role: str | None
    status: str
    reason_code: str | None
    method: str | None
    path: str | None
    parameter: str | None
    status_code: int | None
    elapsed_ms: float | None
    body_bytes: int | None
    body_sha256: str | None
    response_excerpt: str | None
    truncated: bool
    log_excerpts: tuple[str, ...]
    evidence_ids: tuple[str, ...]


def normalize(record: ExecutionRecord, evidence: dict[str, EvidenceItem]) -> Observation:
    """Convert a record without reconstructing absent or redacted bytes."""
    response = record.response
    request = record.request
    response_excerpt: str | None = None
    response_clipped = False
    if response is not None:
        response_excerpt, response_clipped = _sanitize_bounded(response.excerpt)
    logs: list[str] = []
    log_clipped = False
    for item in record.evidence_ids:
        sanitized_log, clipped = _sanitize_bounded(evidence[item].excerpt)
        logs.append(sanitized_log)
        log_clipped = log_clipped or clipped
    upstream_truncated = bool(response and response.truncated) or any(
        evidence[item].truncated for item in record.evidence_ids
    )
    return Observation(
        plan_id=record.plan_id,
        candidate_id=record.candidate_id,
        test_id=record.test_id,
        role=record.role,
        status=record.status,
        reason_code=record.reason_code,
        method=request.method if request else None,
        path=request.path if request else None,
        parameter=request.parameter if request else None,
        status_code=response.status_code if response else None,
        elapsed_ms=response.elapsed_ms if response else None,
        body_bytes=response.body_bytes if response else None,
        body_sha256=response.body_sha256 if response else None,
        response_excerpt=response_excerpt,
        truncated=upstream_truncated or response_clipped or log_clipped,
        log_excerpts=tuple(logs),
        evidence_ids=tuple(record.evidence_ids),
    )
