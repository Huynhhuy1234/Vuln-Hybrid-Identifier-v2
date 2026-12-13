"""Bounded loader for the actual Module 2 public contract."""

from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path

from jsonschema import ValidationError as SchemaError
from jsonschema import validate
from pydantic import ValidationError

from module_ai_agent.schemas import PlanEnvelope
from module_sandbox.config.settings import Settings


class PlanLoadError(ValueError):
    """Input is unsafe or incompatible with Module 2 schema v1.0."""


def _check_known_fields(document: dict[str, object]) -> None:
    """Reject unexpected executable fields ignored by Module 2 Pydantic models."""
    allowed_envelope = {"schema_version", "source_scan", "plans", "diagnostics"}
    allowed_plan = {
        "plan_id",
        "candidate_id",
        "language",
        "hypothesized_cwes",
        "readiness",
        "reasoning",
        "target",
        "prerequisites",
        "test_cases",
        "execution_status",
        "evidence_catalog",
        "diagnostics",
        "provider",
        "model_id",
        "prompt_version",
    }
    allowed_target = {"method", "route", "parameter"}
    allowed_case = {"test_id", "kind", "input", "expected_observation", "evidence_ids"}
    if set(document) - allowed_envelope:
        raise PlanLoadError("unknown envelope field")
    plans = document.get("plans", [])
    if not isinstance(plans, list):
        return
    for plan in plans:
        if not isinstance(plan, dict):
            return
        if set(plan) - allowed_plan:
            raise PlanLoadError("unknown plan field")
        target = plan.get("target")
        if isinstance(target, dict) and set(target) - allowed_target:
            raise PlanLoadError("unknown target field")
        cases = plan.get("test_cases", [])
        if isinstance(cases, list):
            for case in cases:
                if isinstance(case, dict) and set(case) - allowed_case:
                    raise PlanLoadError("unknown test field")


def load_plans(path: Path, settings: Settings) -> PlanEnvelope:
    """Load and validate a bounded Module 2 envelope without executing it.

    Args:
        path: Plan JSON file.
        settings: Intake resource limits.

    Raises:
        PlanLoadError: The file is too large, malformed, or schema incompatible.

    """
    try:
        with path.open("rb") as stream:
            raw = stream.read(settings.max_plan_bytes + 1)
    except OSError as exc:
        raise PlanLoadError(f"cannot read plans: {exc}") from exc
    if len(raw) > settings.max_plan_bytes:
        raise PlanLoadError("plan input exceeds max_plan_bytes")
    try:
        document = json.loads(raw.decode("utf-8"))
        if not isinstance(document, dict) or document.get("schema_version") != "1.0":
            raise PlanLoadError("unsupported Module 2 schema version")
        _check_known_fields(document)
        schema_path = files("module_ai_agent.schemas").joinpath("test_plan.schema.json")
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        validate(document, schema)
        envelope = PlanEnvelope.model_validate(document)
    except (
        UnicodeError,
        json.JSONDecodeError,
        RecursionError,
        SchemaError,
        ValidationError,
    ) as exc:
        # Schema failures can contain attacker supplied values; emit only the category.
        raise PlanLoadError(f"invalid Module 2 plans: {type(exc).__name__}") from exc
    ids = [plan.plan_id for plan in envelope.plans]
    if len(ids) != len(set(ids)):
        raise PlanLoadError("duplicate plan_id")
    for plan in envelope.plans:
        case_ids = [case.test_id for case in plan.test_cases]
        if len(case_ids) != len(set(case_ids)):
            raise PlanLoadError("duplicate test_id")
    return envelope
