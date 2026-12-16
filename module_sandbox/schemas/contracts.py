"""Strict versioned execution evidence contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    """Reject unknown fields at Module 3 output boundaries."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class RequestObservation(StrictModel):
    """Sanitized request metadata without input values or credentials."""

    method: Literal["GET", "POST"]
    path: str
    parameter: str


class ResponseObservation(StrictModel):
    """Bounded HTTP response facts; no vulnerability verdict."""

    status_code: int = Field(ge=100, le=599)
    elapsed_ms: float = Field(ge=0)
    body_bytes: int = Field(ge=0)
    body_sha256: str
    excerpt: str
    truncated: bool
    content_type: str | None = None


class EvidenceItem(StrictModel):
    """Sanitized application log evidence linked to a record."""

    evidence_id: str
    kind: Literal["application_log"]
    excerpt: str
    truncated: bool


class SandboxMetadata(StrictModel):
    """Provenance of the trusted execution environment."""

    runtime: Literal["none", "docker"]
    image_ref: str | None
    image_digest: str | None
    lab_config_sha256: str
    mounted_source_sha256: str | None = None
    isolation_boundary: str = "container_namespace_hardened_not_absolute"


class ExecutionRecord(StrictModel):
    """One admitted test or one explicitly skipped plan."""

    plan_id: str
    candidate_id: str
    test_id: str | None
    role: Literal["setup", "baseline", "probe"] | None
    sequence_index: int | None
    status: Literal["completed", "skipped", "failed", "blocked"]
    reason_code: str | None = None
    request: RequestObservation | None = None
    response: ResponseObservation | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    source_evidence_ids: list[str] = Field(default_factory=list)
    transport_error: str | None = None


class ExecutionEnvelope(StrictModel):
    """Machine validated observations for future Module 4 consumption."""

    schema_version: Literal["1.0"]
    run_id: str
    source_plan_schema_version: Literal["1.0"]
    source_scan_id: str | None
    lab_id: str
    execution_mode: Literal["dry_run", "docker"]
    status: Literal["completed", "partial", "failed", "blocked"]
    started_at: datetime
    finished_at: datetime
    sandbox: SandboxMetadata
    records: list[ExecutionRecord]
    evidence: list[EvidenceItem]
    errors: list[str]
