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

OracleKind = Literal["sql_semantics", "browser_marker", "process_marker", "file_canary"]
LAB_DB_ORACLE_MARKER = "[WP_LAB_DB_ORACLE] sql_error="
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


def extract_lab_sql_oracle(
    trace: ExecutionEnvelope, baseline: Observation, probe: Observation
) -> TrustedOracle | None:
    """Build a sql_semantics TrustedOracle from structured owned-lab DB telemetry.

    Requires a real Docker sandbox run with verified 64-hex image_digest and
    mounted_source_sha256, zero DB error markers on the baseline, and at least
    one structured `[WP_LAB_DB_ORACLE] sql_error=` marker on the probe.
    """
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
    baseline_has_marker = any(LAB_DB_ORACLE_MARKER in item for item in baseline_texts)
    probe_has_marker = any(LAB_DB_ORACLE_MARKER in item for item in probe_texts)
    if baseline_has_marker or not probe_has_marker:
        return None
    return TrustedOracle(
        kind="sql_semantics",
        run_id=trace.run_id,
        plan_id=probe.plan_id,
        candidate_id=probe.candidate_id,
        test_id=probe.test_id,
        producer=f"lab-db-oracle:{trace.lab_id}",
        attested=True,
        owned_lab=True,
        baseline_absent=True,
        outcome_observed=True,
    )


class MonitoringProvider(Protocol):
    """Supply independently authenticated local telemetry in a future version."""

    def get_oracle(self, run_id: str, plan_id: str, test_id: str) -> TrustedOracle | None:
        """Return validated proof for an exact run, plan and probe."""
