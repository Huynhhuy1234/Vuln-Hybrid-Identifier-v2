"""Exact cross-module identity and reference validation."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from module_verification.input.loader import InputError, LoadedInputs

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def _safe_id(value: str | None, description: str) -> None:
    if value is None or not _SAFE_ID.fullmatch(value):
        raise InputError(f"unsafe or missing {description}")


def _unique(values: list[str], description: str) -> None:
    if len(values) != len(set(values)):
        raise InputError(f"duplicate {description}")


def _candidate_descriptor(item: Mapping[str, object]) -> tuple[object, object, object]:
    location = item.get("location")
    loc = location if isinstance(location, Mapping) else {}
    file_path = item.get("file_path") if item.get("file_path") is not None else loc.get("file_path")
    line = item.get("line")
    if line is None:
        line = item.get("start_line") if item.get("start_line") is not None else loc.get("line")
    if line is None:
        line = loc.get("start_line")
    return (item.get("kind"), file_path, line)


def _catalog_descriptor(item: object) -> tuple[object, object, object]:
    return (
        getattr(item, "kind", None),
        getattr(item, "file_path", None),
        getattr(item, "line", None),
    )


def _validate_evidence_catalog(
    readiness: str,
    catalog: Sequence[object],
    candidate_evidence: Sequence[Mapping[str, object]],
) -> None:
    expected = [_candidate_descriptor(item) for item in candidate_evidence]
    actual = [_catalog_descriptor(item) for item in catalog]
    if readiness == "ready":
        if actual != expected:
            raise InputError("plan evidence differs from candidate evidence")
        return
    cursor = 0
    for descriptor in actual:
        while cursor < len(expected) and expected[cursor] != descriptor:
            cursor += 1
        if cursor == len(expected):
            raise InputError("plan evidence differs from candidate evidence")
        cursor += 1


def validate_integrity(inputs: LoadedInputs) -> None:
    """Reject ambiguous joins, orphan references and impossible records.

    Args:
        inputs: Three schema-valid upstream documents.

    Raises:
        InputError: The cross-module provenance chain is inconsistent.

    """
    candidates, plans, traces = inputs.candidates, inputs.plans, inputs.traces
    scan_id = candidates.scan.get("scan_id")
    if not isinstance(scan_id, str):
        raise InputError("missing Module 1 scan_id")
    _safe_id(scan_id, "Module 1 scan_id")
    _safe_id(traces.run_id, "trace run_id")
    _safe_id(traces.lab_id, "trace lab_id")
    if plans.source_scan.get("schema_version") != "2.0":
        raise InputError("plan source scan version mismatch")
    if plans.source_scan.get("scan_id") != scan_id or traces.source_scan_id != scan_id:
        raise InputError("foreign or missing source scan ID")
    if traces.source_plan_schema_version != plans.schema_version:
        raise InputError("trace source plan version mismatch")
    if traces.started_at.tzinfo is None or traces.finished_at.tzinfo is None:
        raise InputError("trace timestamps must include UTC offsets")
    if traces.finished_at < traces.started_at:
        raise InputError("trace timestamps are reversed")
    if traces.execution_mode == "dry_run" and traces.sandbox.runtime != "none":
        raise InputError("dry run declares runtime")
    if traces.execution_mode == "docker" and traces.sandbox.runtime != "docker":
        raise InputError("docker mode lacks runtime metadata")
    for candidate in candidates.candidates:
        _safe_id(candidate.id, "candidate ID")
    candidate_by_id = {item.id: item for item in candidates.candidates}
    _unique([item.id for item in candidates.candidates], "candidate ID")
    _unique([item.plan_id for item in plans.plans], "plan ID")
    _unique([item.candidate_id for item in plans.plans], "plan candidate ID")
    plan_by_id = {item.plan_id: item for item in plans.plans}
    for plan in plans.plans:
        _safe_id(plan.plan_id, "plan ID")
        candidate = candidate_by_id.get(plan.candidate_id)
        if candidate is None:
            raise InputError("plan refers to missing candidate")
        if plan.language != candidate.language:
            raise InputError("plan candidate language mismatch")
        candidate_cwes = {item.cwe for item in candidate.cwe_hypotheses}
        for hypothesis in plan.hypothesized_cwes:
            if hypothesis.origin == "static" and hypothesis.cwe not in candidate_cwes:
                raise InputError("plan claims foreign static CWE")
        static_ids = [item.evidence_id for item in plan.evidence_catalog]
        for identifier in static_ids:
            _safe_id(identifier, "source evidence ID")
        _unique(static_ids, "plan evidence ID")
        if len(static_ids) > len(candidate.evidence):
            raise InputError("plan has more source evidence than candidate")
        if plan.readiness == "ready" and len(static_ids) != len(candidate.evidence):
            raise InputError("ready plan source evidence catalog is incomplete")
        # Module 1 has no evidence IDs. Module 2 creates catalog IDs while
        # enumerating candidate evidence, so compare inherited descriptors.
        _validate_evidence_catalog(plan.readiness, plan.evidence_catalog, candidate.evidence)
        if not set(plan.reasoning.supporting_evidence_ids).issubset(static_ids):
            raise InputError("reasoning cites orphan source evidence")
        _unique([item.test_id for item in plan.test_cases], "test ID in plan")
        if plan.readiness == "ready":
            kinds = [item.kind for item in plan.test_cases]
            if (
                len(kinds) < 2
                or len(kinds) > 4
                or kinds[0] != "baseline"
                or any(kind != "security_probe" for kind in kinds[1:])
            ):
                raise InputError("ready plan requires one baseline and one to three probes")
        for test in plan.test_cases:
            _safe_id(test.test_id, "test ID")
            if not set(test.evidence_ids).issubset(static_ids):
                raise InputError("test cites orphan source evidence")
    evidence_ids = [item.evidence_id for item in traces.evidence]
    for identifier in evidence_ids:
        _safe_id(identifier, "runtime evidence ID")
    _unique(evidence_ids, "runtime evidence ID")
    record_keys: list[tuple[str, str | None]] = []
    sequence_by_plan: dict[str, dict[str, int]] = {}
    used_evidence: set[str] = set()
    for record in traces.records:
        plan = plan_by_id.get(record.plan_id)
        if plan is None or record.candidate_id != plan.candidate_id:
            raise InputError("trace record refers to foreign plan or candidate")
        record_keys.append((record.plan_id, record.test_id))
        cases = {item.test_id: item for item in plan.test_cases}
        plan_static_ids = {item.evidence_id for item in plan.evidence_catalog}
        if not set(record.source_evidence_ids).issubset(plan_static_ids):
            raise InputError("trace cites orphan source evidence")
        if record.test_id is None:
            if (
                record.role is not None
                or record.sequence_index is not None
                or record.status == "completed"
                or record.request is not None
                or record.response is not None
            ):
                raise InputError("malformed plan-level skip record")
        else:
            case = cases.get(record.test_id)
            if case is None:
                raise InputError("orphan trace test ID")
            if case.kind == "security_probe":
                expected_role: str | None = "probe"
            elif case.kind == "baseline":
                expected_role = "baseline"
            else:
                expected_role = None
            if expected_role is None or record.role != expected_role:
                raise InputError("trace test role mismatch")
            if record.sequence_index is None or record.sequence_index < 0:
                raise InputError("missing test sequence index")
            sequence_by_plan.setdefault(record.plan_id, {})[record.test_id] = record.sequence_index
            if record.request is not None and (
                plan.target is None
                or record.request.method != (plan.target.method or "").upper()
                or record.request.path != plan.target.route
                or record.request.parameter != plan.target.parameter
            ):
                raise InputError("trace request differs from plan target")
            if set(record.source_evidence_ids) != set(case.evidence_ids):
                raise InputError("trace source evidence differs from test")
        if not set(record.evidence_ids).issubset(evidence_ids):
            raise InputError("orphan runtime evidence ID")
        if used_evidence.intersection(record.evidence_ids):
            raise InputError("runtime evidence belongs to multiple records")
        used_evidence.update(record.evidence_ids)
        if record.status == "completed" and (record.response is None or record.request is None):
            raise InputError("completed test lacks HTTP observation")
        if record.status != "completed" and record.evidence_ids:
            raise InputError("uncompleted test contains response or evidence")
        if (
            record.status != "completed"
            and record.response is not None
            and not (record.status == "failed" and record.reason_code == "evidence_incomplete")
        ):
            raise InputError("uncompleted test contains response")
        if traces.execution_mode == "dry_run" and record.status == "completed":
            raise InputError("dry run contains completed test")
    if len(record_keys) != len(set(record_keys)):
        raise InputError("duplicate trace record")
    if set(evidence_ids) != used_evidence:
        raise InputError("unreferenced runtime evidence")
    for plan in plans.plans:
        sequence = sequence_by_plan.get(plan.plan_id, {})
        if len(sequence.values()) != len(set(sequence.values())):
            raise InputError("duplicate sequence index in plan")
        baselines = [case.test_id for case in plan.test_cases if case.kind == "baseline"]
        probes = [case.test_id for case in plan.test_cases if case.kind == "security_probe"]
        if len(baselines) > 1:
            raise InputError("ambiguous baseline tests")
        if baselines and probes and all(item in sequence for item in (baselines[0], *probes)):
            if any(sequence[baselines[0]] >= sequence[item] for item in probes):
                raise InputError("probe sequence precedes baseline")
