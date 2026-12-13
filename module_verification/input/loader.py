"""Bounded, read-only adapters to the three published upstream contracts."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path, PurePosixPath
from typing import Any

from jsonschema import Draft202012Validator
from pydantic import ValidationError

from module_ai_agent.schemas.contracts import CandidateEnvelope, PlanEnvelope
from module_sandbox.schemas.contracts import ExecutionEnvelope

MAX_INPUT_BYTES = 2_000_000
MAX_DEPTH = 32
MAX_ITEMS = 10_000
MAX_STRING = 16_384


class InputError(ValueError):
    """Unsafe, invalid or incompatible upstream document."""


@dataclass(frozen=True)
class LoadedInputs:
    """Validated upstream models and exact file hashes."""

    candidates: CandidateEnvelope
    plans: PlanEnvelope
    traces: ExecutionEnvelope
    hashes: dict[str, str]


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise InputError("nonstandard JSON constant")


def _check_limits(value: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise InputError("JSON nesting exceeds limit")
    if isinstance(value, str) and len(value) > MAX_STRING:
        raise InputError("JSON string exceeds limit")
    elif isinstance(value, dict):
        if len(value) > MAX_ITEMS:
            raise InputError("JSON collection exceeds limit")
        for key, item in value.items():
            _check_limits(key, depth + 1)
            _check_limits(item, depth + 1)
    elif isinstance(value, list):
        if len(value) > MAX_ITEMS:
            raise InputError("JSON collection exceeds limit")
        for item in value:
            _check_limits(item, depth + 1)


def _check_file_paths(value: Any) -> None:
    """Reject unsafe project-relative source references without opening them."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "file_path" and item is not None:
                if not isinstance(item, str):
                    raise InputError("source file_path is not a string")
                normalized = item.replace("\\", "/")
                path = PurePosixPath(normalized)
                if (
                    not normalized
                    or not path.parts
                    or path.is_absolute()
                    or normalized.startswith("//")
                    or ".." in path.parts
                    or ":" in path.parts[0]
                ):
                    raise InputError("unsafe source file_path")
            else:
                _check_file_paths(item)
    elif isinstance(value, list):
        for item in value:
            _check_file_paths(item)


def _read(
    path: Path, label: str, version: str, schema_package: str, schema_name: str
) -> tuple[dict[str, Any], str]:
    """Read one JSON file, enforce resource limits, and validate its real schema."""
    try:
        if not path.is_file():
            raise InputError(f"cannot read {label} input")
        with path.open("rb") as stream:
            raw = stream.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise InputError(f"cannot read {label} input") from exc
    if len(raw) > MAX_INPUT_BYTES:
        raise InputError(f"{label} input exceeds byte limit")
    try:
        document = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant
        )
    except RecursionError as exc:
        raise InputError("JSON nesting exceeds limit") from exc
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise InputError(f"malformed {label} JSON") from exc
    _check_limits(document)
    if not isinstance(document, dict) or document.get("schema_version") != version:
        raise InputError(f"unsupported {label} schema version; expected {version}")
    schema = json.loads(files(schema_package).joinpath(schema_name).read_text(encoding="utf-8"))
    errors = Draft202012Validator(schema).iter_errors(document)
    if next(errors, None) is not None:
        raise InputError(f"invalid {label} schema")
    if label == "candidates":
        for candidate in document["candidates"]:
            for field in ("anchor", "evidence", "paths", "provenance"):
                _check_file_paths(candidate.get(field))
    if label == "plans":
        for plan in document.get("plans", []):
            _check_file_paths(plan.get("evidence_catalog"))
    return document, hashlib.sha256(raw).hexdigest()


def load_inputs(candidate_path: Path, plan_path: Path, trace_path: Path) -> LoadedInputs:
    """Load three authentic versioned upstream documents without mutation."""
    specs = (
        (
            candidate_path,
            "candidates",
            "2.0",
            "module_static.schemas",
            "candidate.schema.json",
            CandidateEnvelope,
        ),
        (
            plan_path,
            "plans",
            "1.0",
            "module_ai_agent.schemas",
            "test_plan.schema.json",
            PlanEnvelope,
        ),
        (
            trace_path,
            "traces",
            "1.0",
            "module_sandbox.schemas",
            "execution_trace.schema.json",
            ExecutionEnvelope,
        ),
    )
    models = []
    hashes = {}
    for path, label, version, package, name, model in specs:
        document, digest = _read(path, label, version, package, name)
        try:
            models.append(model.model_validate(document))
        except ValidationError as exc:
            raise InputError(f"invalid {label} fields") from exc
        hashes[label] = digest
    return LoadedInputs(*models, hashes)
