"""Versioned input and output contracts for Module 2."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SUPPORTED_CWES: frozenset[str] = frozenset({"CWE-79", "CWE-89", "CWE-78", "CWE-22"})
SUPPORTED_LANGUAGES: frozenset[str] = frozenset({"java", "php"})
BRANCH_GUARD_REASON = "conditional_branch_guard"


def is_branch_guarded_static_candidate(candidate: Candidate) -> bool:
    """Report whether a candidate is incomplete solely due to a conditional branch guard."""
    if candidate.analysis_status != "incomplete" or not candidate.paths:
        return False
    if not candidate.unresolved or any(
        item.get("reason") != BRANCH_GUARD_REASON for item in candidate.unresolved
    ):
        return False
    if not any(sig.kind == "static" for sig in candidate.signals):
        return False
    if not any(hyp.cwe in SUPPORTED_CWES for hyp in candidate.cwe_hypotheses):
        return False
    entry = candidate.entry_context or {}
    return bool(entry.get("route") and entry.get("method") and entry.get("basis"))


class SourceModel(BaseModel):
    """Preserve Module 1 fields not interpreted by Module 2."""

    model_config = ConfigDict(extra="allow")


class Anchor(SourceModel):
    """Project-relative position of a candidate."""

    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    symbol: str | None = None
    granularity: Literal["sink", "method"]

    @model_validator(mode="after")
    def check_lines(self) -> Anchor:
        """Reject reversed source spans."""
        if self.end_line < self.start_line:
            raise ValueError("anchor end_line precedes start_line")
        return self


class Hypothesis(SourceModel):
    """CWE hypothesis with explicit provenance."""

    cwe: str
    score: float | None = None
    score_type: str | None = None


class Signal(SourceModel):
    """Static or binary ML signal."""

    backend_id: str
    kind: Literal["static", "ml"]
    score: float | None = None


class PathRecord(SourceModel):
    """Module 1 taint path and its completion flag."""

    steps: list[dict[str, Any]]
    complete: bool


class Candidate(SourceModel):
    """Candidate V2 fields consumed by planning."""

    id: str = Field(pattern=r"^CAND-[A-F0-9]{16}$")
    language: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    anchor: Anchor
    cwe_hypotheses: list[Hypothesis]
    analysis_status: Literal["suspected", "incomplete", "unknown_suspicion"]
    signals: list[Signal] = Field(min_length=1)
    fused_score: None = None
    evidence: list[dict[str, Any]]
    paths: list[PathRecord]
    unresolved: list[dict[str, Any]]
    entry_context: dict[str, Any] | None = None
    provenance: list[dict[str, Any]]


class CandidateEnvelope(SourceModel):
    """Actual Module 1 Candidate V2 envelope."""

    schema_version: Literal["2.0"]
    project: dict[str, Any]
    scan: dict[str, Any]
    capabilities: list[dict[str, Any]]
    diagnostics: list[dict[str, Any]]
    candidates: list[Candidate]

    @field_validator("candidates")
    @classmethod
    def unique_ids(cls, values: list[Candidate]) -> list[Candidate]:
        """Require one record per candidate ID."""
        if len({item.id for item in values}) != len(values):
            raise ValueError("duplicate candidate ID")
        return values


class EvidenceRef(BaseModel):
    """Stable local reference to a Module 1 or source excerpt record."""

    evidence_id: str
    kind: str
    file_path: str | None = None
    line: int | None = None
    expression: str | None = None


class HypothesisClaim(BaseModel):
    """CWE hypothesis with explicit static or AI origin."""

    model_config = ConfigDict(extra="forbid")

    cwe: str = Field(pattern=r"^CWE-[0-9]+$")
    origin: Literal["static", "ai"]


class ReasoningResult(BaseModel):
    """Grounded facts and hypotheses, with uncertainty kept explicit."""

    model_config = ConfigDict(extra="forbid")

    summary: str
    observed_facts: list[str]
    supporting_evidence_ids: list[str]
    hypotheses: list[HypothesisClaim]
    assumptions: list[str]
    uncertainties: list[str]
    missing_context: list[str]
    disposition: Literal["plausible", "uncertain", "unsupported"]


class Target(BaseModel):
    """HTTP target known from Module 1 evidence, if any."""

    model_config = ConfigDict(extra="forbid")

    method: str | None = None
    route: str | None = None
    parameter: str | None = None


class ParameterInput(BaseModel):
    """Single parameter name/value pair compatible with strict JSON Schema."""

    model_config = ConfigDict(extra="forbid")

    name: str
    value: str


class LLMTestCase(BaseModel):
    """Strict-schema test case returned by LLM providers before ID assignment."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["baseline", "security_probe"]
    inputs: list[ParameterInput]
    expected_observation: str
    evidence_ids: list[str]


class LLMGenerationDraft(BaseModel):
    """Strict-schema provider output mapped into a normalized GenerationDraft."""

    model_config = ConfigDict(extra="forbid")

    target: Target
    prerequisites: list[str]
    test_cases: list[LLMTestCase]
    diagnostics: list[str]


class TestCase(BaseModel):
    """Non-executed test case for an authorized sandbox."""

    test_id: str
    kind: Literal["baseline", "security_probe"]
    input: dict[str, str]
    expected_observation: str
    evidence_ids: list[str]


class GenerationDraft(BaseModel):
    """Provider-produced test content before cross-reference validation."""

    target: Target
    prerequisites: list[str]
    test_cases: list[TestCase]
    diagnostics: list[str]


class TestPlan(BaseModel):
    """Validated plan for exactly one candidate."""

    plan_id: str
    candidate_id: str
    language: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    hypothesized_cwes: list[HypothesisClaim]
    readiness: Literal["ready", "needs_context", "unsupported"]
    reasoning: ReasoningResult
    target: Target
    prerequisites: list[str]
    test_cases: list[TestCase]
    execution_status: Literal["not_executed"] = "not_executed"
    evidence_catalog: list[EvidenceRef]
    diagnostics: list[str]
    provider: str
    model_id: str
    prompt_version: str


class PlanEnvelope(BaseModel):
    """Top-level versioned test_plans.json contract."""

    schema_version: Literal["1.0"]
    source_scan: dict[str, str]
    plans: list[TestPlan] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)
