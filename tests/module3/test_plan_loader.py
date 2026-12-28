"""Bounded Module 2 input tests."""

import json
from pathlib import Path

import pytest

from module_sandbox.config.settings import Settings
from module_sandbox.input.plan_loader import PlanLoadError, load_plans

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    "name",
    ["plan_ready.json", "plan_needs_context.json", "plan_unsupported.json"],
)
def test_real_contract_fixtures(name: str) -> None:
    """All synthetic fixtures obey the real Module 2 schema."""
    assert load_plans(FIXTURES / name, Settings()).schema_version == "1.0"


def test_version_and_size_rejected(tmp_path: Path) -> None:
    """Unsupported and oversized files fail before any runtime work."""
    source = json.loads((FIXTURES / "plan_ready.json").read_text(encoding="utf-8"))
    source["schema_version"] = "2.0"
    path = tmp_path / "plans.json"
    path.write_text(json.dumps(source), encoding="utf-8")
    with pytest.raises(PlanLoadError, match="version"):
        load_plans(path, Settings())
    path.write_bytes(b"x" * 101)
    with pytest.raises(PlanLoadError, match="max_plan_bytes"):
        load_plans(path, Settings(max_plan_bytes=100))


def test_invalid_payload_rejected(tmp_path: Path) -> None:
    """Malformed schema content is an input error."""
    path = tmp_path / "plans.json"
    path.write_text('{"schema_version": "1.0", "source_scan": []}', encoding="utf-8")
    with pytest.raises(PlanLoadError, match="invalid"):
        load_plans(path, Settings())


def test_unknown_fields_rejected(tmp_path: Path) -> None:
    """Ignored Module 2 extras cannot silently turn into executable input."""
    base = json.loads((FIXTURES / "plan_ready.json").read_text(encoding="utf-8"))
    path = tmp_path / "plans.json"

    with_target_extra = json.loads(json.dumps(base))
    with_target_extra["plans"][0]["target"]["url"] = "http://evil.invalid"
    path.write_text(json.dumps(with_target_extra), encoding="utf-8")
    with pytest.raises(PlanLoadError, match="unknown target field"):
        load_plans(path, Settings())

    with_envelope_extra = {**base, "shell_cmd": "whoami"}
    path.write_text(json.dumps(with_envelope_extra), encoding="utf-8")
    with pytest.raises(PlanLoadError, match="unknown envelope field"):
        load_plans(path, Settings())

    with_case_extra = json.loads(json.dumps(base))
    with_case_extra["plans"][0]["test_cases"][0]["headers"] = {"Host": "evil.invalid"}
    path.write_text(json.dumps(with_case_extra), encoding="utf-8")
    with pytest.raises(PlanLoadError, match="unknown test field"):
        load_plans(path, Settings())


def test_duplicate_plan_and_test_ids_rejected(tmp_path: Path) -> None:
    """Duplicate plan_id or test_id values fail closed at intake."""
    base = json.loads((FIXTURES / "plan_ready.json").read_text(encoding="utf-8"))
    path = tmp_path / "plans.json"

    dup_plans = json.loads(json.dumps(base))
    dup_plans["plans"].append(json.loads(json.dumps(base["plans"][0])))
    path.write_text(json.dumps(dup_plans), encoding="utf-8")
    with pytest.raises(PlanLoadError, match="duplicate plan_id"):
        load_plans(path, Settings())

    dup_cases = json.loads(json.dumps(base))
    dup_cases["plans"][0]["test_cases"][1]["test_id"] = "TEST-001"
    path.write_text(json.dumps(dup_cases), encoding="utf-8")
    with pytest.raises(PlanLoadError, match="duplicate test_id"):
        load_plans(path, Settings())


def test_deeply_nested_json_recursion_error_rejected(tmp_path: Path) -> None:
    """Deeply nested JSON raising RecursionError converts cleanly to PlanLoadError."""
    path = tmp_path / "nested.json"
    depth = 5000
    path.write_text("[" * depth + "]" * depth, encoding="utf-8")
    with pytest.raises(PlanLoadError, match="RecursionError"):
        load_plans(path, Settings())
