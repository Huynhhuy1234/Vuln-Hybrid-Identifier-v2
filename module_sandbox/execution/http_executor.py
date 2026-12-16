"""Convert a bounded HTTP action into an observation record."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from urllib.parse import urlsplit

import httpx

from module_sandbox.config.settings import Settings
from module_sandbox.evidence.collector import redact_observation
from module_sandbox.execution.transport import Transport
from module_sandbox.input.plan_adapter import ExecutionTask
from module_sandbox.schemas.contracts import (
    ExecutionRecord,
    RequestObservation,
    ResponseObservation,
)


def execute_task(
    task: ExecutionTask,
    base_url: str,
    transport: Transport,
    settings: Settings,
    remaining_seconds: float | None = None,
    redact_values: Sequence[str] = (),
) -> ExecutionRecord:
    """Run one admitted task against the owned loopback endpoint.

    Args:
        task: Admitted scheduled task.
        base_url: Runtime supplied loopback base URL.
        transport: Per-plan HTTP transport.
        settings: Request and response bounds.
        remaining_seconds: Remaining total run budget, if supplied.
        redact_values: Previously sent input values in the current run.

    """
    parsed = urlsplit(base_url)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or not parsed.port
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("runtime endpoint is not loopback HTTP")
    route_parts = urlsplit(task.path)
    if (
        not task.path.startswith("/")
        or task.path.startswith("//")
        or "\\" in task.path
        or route_parts.scheme
        or route_parts.netloc
        or route_parts.query
        or route_parts.fragment
    ):
        raise ValueError("task path is not a safe relative route")
    request_obs = RequestObservation(method=task.method, path=task.path, parameter=task.parameter)
    source_ids = list(task.source_evidence_ids)
    # Keep the authority runtime owned; only a prevalidated relative route is appended.
    url = base_url.rstrip("/") + task.path
    timeout = (
        min(settings.request_timeout_seconds, remaining_seconds)
        if remaining_seconds is not None
        else settings.request_timeout_seconds
    )
    extra_params = {k: v for k, v in task.inputs if k != task.parameter}
    try:
        if extra_params:
            response = transport.request(
                task.method,
                url,
                task.parameter,
                task.value,
                timeout,
                settings.max_response_bytes,
                extra_params=extra_params,
            )
        else:
            response = transport.request(
                task.method,
                url,
                task.parameter,
                task.value,
                timeout,
                settings.max_response_bytes,
            )
    except httpx.TimeoutException:
        return ExecutionRecord(
            plan_id=task.plan_id,
            candidate_id=task.candidate_id,
            test_id=task.test_id,
            role=task.role,
            sequence_index=task.sequence_index,
            status="failed",
            reason_code="request_timeout",
            request=request_obs,
            source_evidence_ids=source_ids,
            transport_error="timeout",
        )
    except (httpx.HTTPError, httpx.StreamError, OSError) as exc:
        return ExecutionRecord(
            plan_id=task.plan_id,
            candidate_id=task.candidate_id,
            test_id=task.test_id,
            role=task.role,
            sequence_index=task.sequence_index,
            status="failed",
            reason_code="transport_error",
            request=request_obs,
            source_evidence_ids=source_ids,
            transport_error=type(exc).__name__,
        )
    if not (100 <= response.status_code <= 599):
        return ExecutionRecord(
            plan_id=task.plan_id,
            candidate_id=task.candidate_id,
            test_id=task.test_id,
            role=task.role,
            sequence_index=task.sequence_index,
            status="failed",
            reason_code="transport_error",
            request=request_obs,
            source_evidence_ids=source_ids,
            transport_error=f"InvalidHTTPStatus_{response.status_code}",
        )
    if 300 <= response.status_code < 400 and not (
        task.role == "setup" and task.path == "/wp-login.php" and response.status_code == 302
    ):
        return ExecutionRecord(
            plan_id=task.plan_id,
            candidate_id=task.candidate_id,
            test_id=task.test_id,
            role=task.role,
            sequence_index=task.sequence_index,
            status="blocked",
            reason_code="redirect_blocked",
            request=request_obs,
            source_evidence_ids=source_ids,
        )
    decoded = response.body.decode("utf-8", errors="replace")
    excerpt = redact_observation(decoded, (*redact_values, task.value), redact_values=False)
    excerpt_bytes = excerpt.encode("utf-8")
    excerpt_clipped = len(excerpt_bytes) > settings.max_response_bytes
    if excerpt_clipped:
        excerpt = excerpt_bytes[: settings.max_response_bytes].decode("utf-8", errors="ignore")
    return ExecutionRecord(
        plan_id=task.plan_id,
        candidate_id=task.candidate_id,
        test_id=task.test_id,
        role=task.role,
        sequence_index=task.sequence_index,
        status="completed",
        request=request_obs,
        response=ResponseObservation(
            status_code=response.status_code,
            elapsed_ms=response.elapsed_ms,
            body_bytes=len(response.body),
            body_sha256=hashlib.sha256(response.body).hexdigest(),
            excerpt=excerpt,
            truncated=response.truncated or excerpt_clipped,
            content_type=response.content_type,
        ),
        source_evidence_ids=source_ids,
    )
