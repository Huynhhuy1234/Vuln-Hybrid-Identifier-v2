"""Deterministic baseline/probe comparison without proof inference."""

from __future__ import annotations

from dataclasses import dataclass

from module_verification.evidence.normalizer import Observation


@dataclass(frozen=True)
class Comparison:
    """Comparable response facts and explicit quality limitations."""

    comparable: bool
    status_changed: bool | None
    body_hash_changed: bool | None
    elapsed_ms_delta: float | None
    reasons: tuple[str, ...]


def compare(baseline: Observation | None, probe: Observation | None) -> Comparison:
    """Compare completed requests only in the same plan and target context."""
    reasons = []
    if baseline is None:
        reasons.append("missing_baseline")
    if probe is None:
        reasons.append("missing_probe")
    if reasons:
        return Comparison(False, None, None, None, tuple(reasons))
    assert baseline is not None and probe is not None
    if baseline.status != "completed":
        reasons.append("baseline_not_completed")
    if probe.status != "completed":
        reasons.append("probe_not_completed")
    if baseline.plan_id != probe.plan_id or baseline.candidate_id != probe.candidate_id:
        reasons.append("foreign_session")
    if (baseline.method, baseline.path, baseline.parameter) != (
        probe.method,
        probe.path,
        probe.parameter,
    ):
        reasons.append("different_target")
    if baseline.status_code is None or probe.status_code is None:
        reasons.append("missing_response")
    if baseline.truncated or probe.truncated:
        reasons.append("truncated_capture")
    comparable = not reasons
    if not comparable:
        return Comparison(False, None, None, None, tuple(reasons))
    return Comparison(
        True,
        baseline.status_code != probe.status_code,
        baseline.body_sha256 != probe.body_sha256,
        probe.elapsed_ms - baseline.elapsed_ms
        if probe.elapsed_ms is not None and baseline.elapsed_ms is not None
        else None,
        (),
    )
