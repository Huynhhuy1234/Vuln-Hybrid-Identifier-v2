"""Sequential, bounded Module 3 execution pipeline."""

from __future__ import annotations

import inspect
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from module_ai_agent.schemas import PlanEnvelope
from module_sandbox.config.settings import Settings
from module_sandbox.core.scheduler import schedule
from module_sandbox.evidence.collector import collect_log
from module_sandbox.evidence.exporter import write_execution
from module_sandbox.execution.http_executor import execute_task
from module_sandbox.execution.transport import Transport
from module_sandbox.input.plan_adapter import ExecutionTask
from module_sandbox.input.plan_loader import load_plans
from module_sandbox.sandbox.lab_registry import get_lab, validate_mount_source
from module_sandbox.sandbox.runtime import SandboxRuntime
from module_sandbox.schemas.contracts import (
    EvidenceItem,
    ExecutionEnvelope,
    ExecutionRecord,
    SandboxMetadata,
)

RecordStatus = Literal["completed", "skipped", "failed", "blocked"]
RunStatus = Literal["completed", "partial", "failed", "blocked"]


class _PipelineStageError(RuntimeError):
    """Internal pipeline failure carrying a stable diagnostic code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def utc_now() -> datetime:
    """Return an aware UTC timestamp."""
    return datetime.now(UTC)


@dataclass(frozen=True)
class RunOptions:
    """Execution budgets, optional read-only mount source, and deterministic test hooks."""

    allow_docker: bool = False
    dry_run: bool = True
    settings: Settings = field(default_factory=Settings)
    run_id: str | None = None
    mount_source: Path | None = None
    clock: Callable[[], datetime] = utc_now
    monotonic: Callable[[], float] = time.monotonic


def _record_for_task(
    task: ExecutionTask,
    status: RecordStatus,
    reason: str,
) -> ExecutionRecord:
    """Create an honest nonexecuted task record."""
    return ExecutionRecord(
        plan_id=task.plan_id,
        candidate_id=task.candidate_id,
        test_id=task.test_id,
        role=task.role,
        sequence_index=task.sequence_index,
        status=status,
        reason_code=reason,
        source_evidence_ids=list(task.source_evidence_ids),
    )


def _rejected_record(plan_id: str, candidate_id: str, reason: str) -> ExecutionRecord:
    """Keep admission failures visible without inventing a test ID."""
    skip_reasons = {
        "needs_context",
        "unsupported",
        "missing_target_or_test_fields",
        "prerequisite_unsatisfied",
    }
    return ExecutionRecord(
        plan_id=plan_id,
        candidate_id=candidate_id,
        test_id=None,
        role=None,
        sequence_index=None,
        status="skipped" if reason in skip_reasons else "blocked",
        reason_code=reason,
    )


def _reconcile_after_failure(
    plans: PlanEnvelope,
    tasks: list[ExecutionTask],
    rejected: dict[str, str],
    existing: list[ExecutionRecord],
) -> list[ExecutionRecord]:
    """Rebuild records in original plan order without dropping rejected plans."""
    recorded_rejected = {item.plan_id: item for item in existing if item.test_id is None}
    recorded_tasks = {
        (item.plan_id, item.test_id): item for item in existing if item.test_id is not None
    }
    rebuilt: list[ExecutionRecord] = []
    for plan in plans.plans:
        if plan.plan_id in rejected:
            rebuilt.append(
                recorded_rejected.get(plan.plan_id)
                or _rejected_record(plan.plan_id, plan.candidate_id, rejected[plan.plan_id])
            )
        else:
            for task in tasks:
                if task.plan_id == plan.plan_id:
                    rebuilt.append(
                        recorded_tasks.get((task.plan_id, task.test_id))
                        or _record_for_task(task, "skipped", "infrastructure_failure")
                    )
    return rebuilt


def _aggregate_run_status(records: list[ExecutionRecord], errors: list[str]) -> RunStatus:
    """Compute overall execution status without mislabeling 0-completed runs as partial."""
    if errors:
        return "failed"
    statuses = {record.status for record in records}
    if "completed" in statuses and ("failed" in statuses or "blocked" in statuses):
        return "partial"
    if "completed" not in statuses and "failed" in statuses:
        return "failed"
    if "completed" not in statuses and "blocked" in statuses:
        return "blocked"
    return "completed"


def run_pipeline(
    plans_path: Path,
    lab_id: str,
    output_path: Path,
    runtime: SandboxRuntime | None = None,
    transport: Transport | None = None,
    options: RunOptions | None = None,
) -> ExecutionEnvelope:
    """Validate, optionally execute, and atomically export observations.

    Args:
        plans_path: Real Module 2 plans JSON.
        lab_id: Checked in local lab ID.
        output_path: Destination for a strict Module 3 envelope.
        runtime: Injected sandbox runtime for live mode.
        transport: Injected per-plan HTTP transport for live mode.
        options: Safety gate and resource budgets.

    """
    opts = options or RunOptions()
    plans = load_plans(plans_path, opts.settings)
    lab = get_lab(lab_id)
    resolved_mount: Path | None = None
    if opts.mount_source is not None:
        if not lab.allow_mount or not lab.mount_target:
            raise ValueError(f"lab '{lab.lab_id}' does not allow mounting external source")
        resolved_mount = validate_mount_source(opts.mount_source)
    tasks, rejected = schedule(plans, lab, opts.settings)
    live = opts.allow_docker and not opts.dry_run
    if not live and not opts.dry_run:
        raise ValueError("live execution requires runtime and transport")
    if live and (runtime is None or transport is None):
        raise ValueError("live execution requires runtime and transport")
    run_id = opts.run_id or "run-" + uuid.uuid4().hex[:12]
    started = opts.clock()
    sandbox = SandboxMetadata(
        runtime="none",
        image_ref=None,
        image_digest=None,
        lab_config_sha256=lab.config_sha256,
    )
    records: list[ExecutionRecord] = []
    evidence: list[EvidenceItem] = []
    errors: list[str] = []
    accepted = {task.plan_id for task in tasks}
    if not live:
        for plan in plans.plans:
            if plan.plan_id in rejected:
                records.append(
                    _rejected_record(plan.plan_id, plan.candidate_id, rejected[plan.plan_id])
                )
            elif plan.plan_id in accepted:
                records.extend(
                    _record_for_task(task, "skipped", "dry_run")
                    for task in tasks
                    if task.plan_id == plan.plan_id
                )
    else:
        assert runtime is not None and transport is not None
        sandbox = runtime.metadata(lab)
        deadline = opts.monotonic() + opts.settings.run_timeout_seconds
        started_runtime = False
        base_url = ""
        sent_values: list[str] = []
        try:
            if tasks:
                try:
                    if resolved_mount is not None:
                        base_url = runtime.start(lab, run_id, mount_source=resolved_mount)
                    else:
                        base_url = runtime.start(lab, run_id)
                except (OSError, RuntimeError, ValueError) as exc:
                    raise _PipelineStageError("sandbox_startup_failed") from exc
                started_runtime = True
                sandbox = runtime.metadata(lab)
                health_timeout = max(
                    opts.settings.health_timeout_seconds,
                    lab.health_timeout_seconds,
                )
                health_budget = min(
                    health_timeout,
                    max(0.0, deadline - opts.monotonic()),
                )
                healthy_sig = inspect.signature(runtime.healthy)
                if "health_expect" in healthy_sig.parameters:
                    is_healthy = runtime.healthy(
                        lab.health_path,
                        health_budget,
                        health_expect=lab.health_expect,
                    )
                else:
                    is_healthy = runtime.healthy(lab.health_path, health_budget)
                if health_budget <= 0 or not is_healthy:
                    raise _PipelineStageError("sandbox_unhealthy")
            for plan in plans.plans:
                if plan.plan_id in rejected:
                    records.append(
                        _rejected_record(plan.plan_id, plan.candidate_id, rejected[plan.plan_id])
                    )
                    continue
                plan_tasks = [task for task in tasks if task.plan_id == plan.plan_id]
                if not plan_tasks:
                    continue
                results: dict[str, str] = {}
                transport.open()
                try:
                    for task in plan_tasks:
                        remaining = deadline - opts.monotonic()
                        if remaining <= 0:
                            record = _record_for_task(task, "skipped", "run_deadline")
                        elif any(results.get(dep) != "completed" for dep in task.dependencies):
                            record = _record_for_task(task, "skipped", "dependency_failed")
                        else:
                            for val in (task.value, *(v for _, v in task.inputs)):
                                if val and val not in sent_values:
                                    sent_values.append(val)
                            task_started = opts.clock()
                            record = execute_task(
                                task,
                                base_url,
                                transport,
                                opts.settings,
                                remaining_seconds=remaining,
                                redact_values=tuple(sent_values),
                            )
                            if record.status == "completed":
                                try:
                                    item = collect_log(
                                        runtime,
                                        task,
                                        opts.settings,
                                        redact_values=tuple(sent_values),
                                        since=task_started,
                                    )
                                    if item is not None:
                                        evidence.append(item)
                                        record = record.model_copy(
                                            update={
                                                "evidence_ids": [
                                                    *record.evidence_ids,
                                                    item.evidence_id,
                                                ],
                                            },
                                        )
                                except (OSError, RuntimeError):
                                    record = record.model_copy(
                                        update={
                                            "status": "failed",
                                            "reason_code": "evidence_incomplete",
                                        },
                                    )
                                    errors.append("evidence_collection_failed")
                        records.append(record)
                        results[task.test_id] = record.status
                finally:
                    transport.close()
        except (_PipelineStageError, OSError, RuntimeError, ValueError, KeyboardInterrupt) as exc:
            if isinstance(exc, KeyboardInterrupt):
                errors.append("interrupted")
            elif isinstance(exc, _PipelineStageError):
                errors.append(exc.code)
            else:
                errors.append(type(exc).__name__)
            records = _reconcile_after_failure(plans, tasks, rejected, records)
        finally:
            # A failed partial start can still own a container/network, so always invoke stop.
            try:
                runtime.stop()
            except (OSError, RuntimeError):
                errors.append("sandbox_cleanup_failed")
            if started_runtime:
                sandbox = runtime.metadata(lab)
    run_status = _aggregate_run_status(records, errors)
    envelope = ExecutionEnvelope(
        schema_version="1.0",
        run_id=run_id,
        source_plan_schema_version=plans.schema_version,
        source_scan_id=plans.source_scan.get("scan_id"),
        lab_id=lab.lab_id,
        execution_mode="docker" if live else "dry_run",
        status=run_status,
        started_at=started,
        finished_at=opts.clock(),
        sandbox=sandbox,
        records=records,
        evidence=evidence,
        errors=errors,
    )
    write_execution(envelope, output_path)
    return envelope
