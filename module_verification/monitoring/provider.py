"""Future trusted, offline supplemental-evidence boundary.

The current CLI does not accept or instantiate a provider. A caller must validate
producer identity and lab ownership before constructing a trusted oracle.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Protocol

if TYPE_CHECKING:
    from module_sandbox.schemas.contracts import ExecutionEnvelope
    from module_verification.evidence.normalizer import Observation

OracleKind = str
LAB_DB_ORACLE_MARKER = "[WP_LAB_DB_ORACLE] sql_error="
LAB_XSS_ORACLE_MARKER = "[WP_LAB_XSS_ORACLE] marker="
LAB_FS_ORACLE_MARKER = "[WP_LAB_FS_ORACLE] canary="
LAB_PROC_ORACLE_MARKER = "[WP_LAB_PROC_ORACLE] marker="
LAB_DESER_ORACLE_MARKER = "[WP_LAB_DESER_ORACLE] marker="
LAB_SSRF_ORACLE_MARKER = "[WP_LAB_SSRF_ORACLE] target="
LAB_REDIRECT_ORACLE_MARKER = "[WP_LAB_REDIRECT_ORACLE] location="
LAB_AUTHZ_ORACLE_MARKER = "[WP_LAB_AUTHZ_ORACLE] action="
LAB_GENERIC_ORACLE_PREFIX = "[WP_LAB_GENERIC_ORACLE] cwe="

_CWE_ORACLE_SPECS: dict[str, tuple[OracleKind, str, str]] = {
    "CWE-89": ("sql_semantics", LAB_DB_ORACLE_MARKER, "lab-db-oracle"),
    "CWE-79": ("browser_marker", LAB_XSS_ORACLE_MARKER, "lab-xss-oracle"),
    "CWE-22": ("file_canary", LAB_FS_ORACLE_MARKER, "lab-fs-oracle"),
    "CWE-78": ("process_marker", LAB_PROC_ORACLE_MARKER, "lab-proc-oracle"),
    "CWE-502": ("deserialization_marker", LAB_DESER_ORACLE_MARKER, "lab-deser-oracle"),
    "CWE-918": ("ssrf_marker", LAB_SSRF_ORACLE_MARKER, "lab-ssrf-oracle"),
    "CWE-601": ("redirect_marker", LAB_REDIRECT_ORACLE_MARKER, "lab-redirect-oracle"),
    "CWE-862": ("authz_marker", LAB_AUTHZ_ORACLE_MARKER, "lab-authz-oracle"),
}


def register_oracle_spec(
    cwe_id: str, oracle_kind: OracleKind, marker: str, producer_prefix: str
) -> None:
    """Register a trusted owned-lab telemetry oracle marker for an additional CWE."""
    if not cwe_id.startswith("CWE-") or not cwe_id[4:].isdigit():
        raise ValueError(f"Invalid CWE identifier: {cwe_id!r}")
    _CWE_ORACLE_SPECS[cwe_id] = (oracle_kind, marker, producer_prefix)
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SOURCE_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class TrustedOracle:
    """Explicit instrumented proof for a single completed probe."""

    kind: OracleKind
    run_id: str
    plan_id: str
    candidate_id: str
    test_id: str
    producer: str
    attested: bool
    owned_lab: bool
    baseline_absent: bool
    outcome_observed: bool


def extract_lab_oracle(
    cwe_id: str,
    trace: ExecutionEnvelope,
    baseline: Observation,
    probe: Observation,
) -> TrustedOracle | None:
    """Build a CWE-specific TrustedOracle from structured owned-lab telemetry."""
    spec = _CWE_ORACLE_SPECS.get(cwe_id)
    if spec is None:
        spec = ("generic_marker", f"{LAB_GENERIC_ORACLE_PREFIX}{cwe_id}", "lab-generic-oracle")
    oracle_kind, marker, producer_prefix = spec
    if trace.execution_mode != "docker" or trace.sandbox.runtime != "docker":
        return None
    if not (
        isinstance(trace.sandbox.image_digest, str)
        and _IMAGE_DIGEST_RE.fullmatch(trace.sandbox.image_digest)
    ):
        return None
    if not (
        isinstance(trace.sandbox.mounted_source_sha256, str)
        and _SOURCE_SHA256_RE.fullmatch(trace.sandbox.mounted_source_sha256)
    ):
        return None
    if not probe.test_id:
        return None
    evidence_map = {item.evidence_id: item.excerpt for item in trace.evidence}
    baseline_texts = [
        *baseline.log_excerpts,
        *(evidence_map[eid] for eid in baseline.evidence_ids if eid in evidence_map),
    ]
    probe_texts = [
        *probe.log_excerpts,
        *(evidence_map[eid] for eid in probe.evidence_ids if eid in evidence_map),
    ]
    baseline_has_marker = any(marker in item for item in baseline_texts)
    probe_has_marker = any(marker in item for item in probe_texts)
    if baseline_has_marker or not probe_has_marker:
        return None
    return TrustedOracle(
        kind=oracle_kind,
        run_id=trace.run_id,
        plan_id=probe.plan_id,
        candidate_id=probe.candidate_id,
        test_id=probe.test_id,
        producer=f"{producer_prefix}:{trace.lab_id}",
        attested=True,
        owned_lab=True,
        baseline_absent=True,
        outcome_observed=True,
    )


def extract_lab_sql_oracle(
    trace: ExecutionEnvelope, baseline: Observation, probe: Observation
) -> TrustedOracle | None:
    """Build a sql_semantics TrustedOracle from structured owned-lab DB telemetry."""
    return extract_lab_oracle("CWE-89", trace, baseline, probe)


class MonitoringProvider(Protocol):
    """Supply independently authenticated local telemetry in a future version."""

    def get_oracle(self, run_id: str, plan_id: str, test_id: str) -> TrustedOracle | None:
        """Return validated proof for an exact run, plan and probe."""
