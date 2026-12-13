"""Strict, bounded Module 4 report contract."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Verdict = Literal["verified", "not_reproduced", "inconclusive", "not_tested", "error"]
Strength = Literal["none", "weak", "strong"]
BoundedId = Annotated[str, Field(min_length=1, max_length=128)]
BoundedText = Annotated[str, Field(min_length=1, max_length=256)]
_SOURCE_KEYS = frozenset({"candidates", "plans", "traces"})


class ReportModel(BaseModel):
    """Reject unexpected report fields."""

    model_config = ConfigDict(extra="forbid")


class SourceProvenance(ReportModel):
    """Input hashes and execution provenance without raw source content."""

    input_file_sha256: dict[str, BoundedId] = Field(min_length=3, max_length=3)
    source_schema_versions: dict[str, BoundedId] = Field(min_length=3, max_length=3)
    source_scan_id: str = Field(min_length=1, max_length=128)
    source_execution_run_id: str = Field(min_length=1, max_length=128)
    lab_id: str = Field(min_length=1, max_length=128)
    image_id: str | None = Field(default=None, max_length=256)
    execution_mode: Literal["dry_run", "docker"]
    provenance_class: Literal["synthetic", "offline_mock", "real_lab", "unknown"]

    @model_validator(mode="after")
    def check_source_keys(self) -> SourceProvenance:
        """Require exact upstream artifact keys for hashes and versions."""
        if (
            set(self.input_file_sha256) != _SOURCE_KEYS
            or set(self.source_schema_versions) != _SOURCE_KEYS
        ):
            raise ValueError("source mappings must contain candidates, plans and traces")
        return self


class ObservationSummary(ReportModel):
    """Small comparison facts, never a reconstructed response body."""

    baseline_status: int | None = None
    probe_status: int | None = None
    status_changed: bool | None = None
    body_hash_changed: bool | None = None
    elapsed_ms_delta: float | None = None
    truncated: bool = False


class VerifiedFinding(ReportModel):
    """One candidate's deterministic evidence-limited conclusion."""

    candidate_id: str = Field(min_length=1, max_length=128)
    plan_id: str | None = Field(default=None, max_length=128)
    cwe_id: str | None = Field(default=None, max_length=32)
    verdict: Verdict
    evidence_strength: Strength
    reason_codes: list[BoundedText] = Field(default_factory=list, max_length=32)
    rationale: list[BoundedText] = Field(default_factory=list, max_length=16)
    supporting_evidence_ids: list[BoundedId] = Field(default_factory=list, max_length=64)
    contradicting_evidence_ids: list[BoundedId] = Field(default_factory=list, max_length=64)
    missing_requirements: list[BoundedText] = Field(default_factory=list, max_length=32)
    test_ids: list[BoundedId] = Field(default_factory=list, max_length=32)
    source_location: str | None = Field(default=None, max_length=256)
    observation_summary: ObservationSummary | None = None


class VerdictCounts(ReportModel):
    """Counts reconciled against findings by report validation."""

    verified: int = Field(ge=0)
    not_reproduced: int = Field(ge=0)
    inconclusive: int = Field(ge=0)
    not_tested: int = Field(ge=0)
    error: int = Field(ge=0)


class VerificationReport(ReportModel):
    """Versioned Module 4 output envelope."""

    schema_version: Literal["1.0"] = "1.0"
    verification_run_id: str = Field(min_length=1, max_length=128)
    created_at: datetime
    source: SourceProvenance
    findings: list[VerifiedFinding] = Field(max_length=1000)
    summary: VerdictCounts
    limitations: list[BoundedText] = Field(default_factory=list, max_length=32)

    @model_validator(mode="after")
    def check_invariants(self) -> VerificationReport:
        """Require UTC, stable ordering, unique candidates and exact counts."""
        offset = self.created_at.utcoffset() if self.created_at.tzinfo is not None else None
        if offset is None or offset.total_seconds() != 0:
            raise ValueError("created_at must be UTC")
        ids = [item.candidate_id for item in self.findings]
        if ids != sorted(set(ids)):
            raise ValueError("findings must have unique sorted candidate IDs")
        for verdict in VerdictCounts.model_fields:
            if getattr(self.summary, verdict) != sum(f.verdict == verdict for f in self.findings):
                raise ValueError("summary does not match findings")
        return self
