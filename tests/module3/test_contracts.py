"""Output contract, immutability, and schema consistency tests."""

import json
from datetime import UTC, datetime
from importlib.resources import files

import pytest
from pydantic import ValidationError

from module_sandbox.schemas.contracts import ExecutionEnvelope, SandboxMetadata


def _sample_payload() -> dict[str, object]:
    """Return a minimal valid ExecutionEnvelope dictionary."""
    instant = datetime(2026, 11, 15, tzinfo=UTC).isoformat()
    return {
        "schema_version": "1.0",
        "run_id": "run-001",
        "source_plan_schema_version": "1.0",
        "source_scan_id": "scan-001",
        "lab_id": "php-mini-lab",
        "execution_mode": "dry_run",
        "status": "completed",
        "started_at": instant,
        "finished_at": instant,
        "sandbox": {
            "runtime": "none",
            "image_ref": None,
            "image_digest": None,
            "lab_config_sha256": "abc123",
        },
        "records": [],
        "evidence": [],
        "errors": [],
    }


def test_generated_schema_matches_contract() -> None:
    """Checked in JSON Schema matches Pydantic v2 and requires schema_version."""
    path = files("module_sandbox.schemas").joinpath("execution_trace.schema.json")
    checked_in = json.loads(path.read_text(encoding="utf-8"))
    generated = ExecutionEnvelope.model_json_schema()
    assert checked_in == generated
    assert "schema_version" in checked_in["required"]


def test_strict_model_forbids_extras_missing_version_and_mutation() -> None:
    """Output contracts require schema_version, reject unknown fields, and are frozen."""
    missing_version = _sample_payload()
    del missing_version["schema_version"]
    with pytest.raises(ValidationError):
        ExecutionEnvelope.model_validate(missing_version)

    with_extra = {**_sample_payload(), "verdict": "vulnerable"}
    with pytest.raises(ValidationError):
        ExecutionEnvelope.model_validate(with_extra)

    meta = SandboxMetadata(
        runtime="none",
        image_ref=None,
        image_digest=None,
        lab_config_sha256="abc123",
    )
    with pytest.raises(ValidationError):
        meta.runtime = "docker"  # type: ignore[misc]


def test_verdict_is_not_a_status() -> None:
    """No Module 3 test or run status claims vulnerability verification."""
    serialized = json.dumps(ExecutionEnvelope.model_json_schema()).lower()
    for forbidden in ("verified", "vulnerable", "exploitable"):
        assert forbidden not in serialized
