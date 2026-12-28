"""Module 4 Pydantic and published JSON Schema tests."""

import json
from datetime import UTC, datetime, timedelta, tzinfo
from importlib.resources import files

import jsonschema
import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from module_verification.reporting.metrics import verdict_counts
from module_verification.schemas.contracts import (
    SourceProvenance,
    VerificationReport,
    VerifiedFinding,
)


class _NullOffsetTz(tzinfo):
    def utcoffset(self, _dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, _dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, _dt: datetime | None) -> str | None:
        return "NULL"


def _load_published_schema() -> dict[str, object]:
    return json.loads(
        files("module_verification.schemas")
        .joinpath("verified_report.schema.json")
        .read_text(encoding="utf-8")
    )


def _report() -> VerificationReport:
    finding = VerifiedFinding(candidate_id="c", verdict="not_tested", evidence_strength="none")
    return VerificationReport(
        verification_run_id="run",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        source=SourceProvenance(
            input_file_sha256={"candidates": "a", "plans": "b", "traces": "c"},
            source_schema_versions={"candidates": "2.0", "plans": "1.0", "traces": "1.0"},
            source_scan_id="scan",
            source_execution_run_id="run",
            lab_id="lab",
            execution_mode="dry_run",
            provenance_class="offline_mock",
        ),
        findings=[finding],
        summary=verdict_counts([finding]),
    )


def test_schema_sync_and_counts() -> None:
    """The published JSON Schema stays identical to the Pydantic v2 contract."""
    report = _report()
    schema = _load_published_schema()
    assert VerificationReport.model_json_schema() == schema
    Draft202012Validator(schema).validate(report.model_dump(mode="json"))
    assert report.summary.not_tested == 1


def test_count_ordering_and_utc_invariants() -> None:
    """Reject misleading summary totals, unsorted findings and non-UTC timestamps."""
    document = _report().model_dump(mode="json")
    document["summary"]["verified"] = 1
    with pytest.raises(ValidationError, match="summary"):
        VerificationReport.model_validate(document)
    document = _report().model_dump(mode="json")
    document["created_at"] = "2026-01-01T00:00:00"
    with pytest.raises(ValidationError, match="UTC"):
        VerificationReport.model_validate(document)
    with pytest.raises(ValidationError, match="UTC"):
        VerificationReport(
            verification_run_id="run",
            created_at=datetime(2026, 1, 1, tzinfo=_NullOffsetTz()),
            source=_report().source,
            findings=[],
            summary=verdict_counts([]),
        )
    unsorted = [
        VerifiedFinding(candidate_id="c-2", verdict="not_tested", evidence_strength="none"),
        VerifiedFinding(candidate_id="c-1", verdict="not_tested", evidence_strength="none"),
    ]
    with pytest.raises(ValidationError, match="unique sorted"):
        VerificationReport(
            verification_run_id="run",
            created_at=datetime(2026, 1, 1, tzinfo=UTC),
            source=_report().source,
            findings=unsorted,
            summary=verdict_counts(unsorted),
        )


def test_bounded_list_items_and_source_keys() -> None:
    """Enforce element maxLength in both Pydantic and JSON Schema, plus source keys."""
    schema = _load_published_schema()
    validator = Draft202012Validator(schema)
    oversized_limitation = _report().model_dump(mode="json")
    oversized_limitation["limitations"] = ["x" * 257]
    with pytest.raises(ValidationError):
        VerificationReport.model_validate(oversized_limitation)
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(oversized_limitation)
    oversized_evidence = _report().model_dump(mode="json")
    oversized_evidence["findings"][0]["supporting_evidence_ids"] = ["e" * 129]
    with pytest.raises(ValidationError):
        VerificationReport.model_validate(oversized_evidence)
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(oversized_evidence)
    bad_keys = _report().model_dump(mode="json")
    bad_keys["source"]["input_file_sha256"] = {"candidates": "a", "plans": "b", "other": "c"}
    with pytest.raises(ValidationError, match="candidates, plans and traces"):
        VerificationReport.model_validate(bad_keys)
