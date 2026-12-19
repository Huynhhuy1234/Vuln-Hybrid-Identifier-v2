"""CWE-specific weak and synthetic strong-oracle policy tests."""

from dataclasses import replace

import pytest

from module_sandbox.schemas.contracts import (
    ExecutionRecord,
    RequestObservation,
    ResponseObservation,
)
from module_verification.evidence.comparator import compare
from module_verification.evidence.normalizer import Observation, normalize
from module_verification.monitoring.provider import TrustedOracle
from module_verification.verification.base import RuleContext
from module_verification.verification.registry import RULES


def _observation(role: str, status: int = 200, excerpt: str = "safe") -> Observation:
    return Observation(
        "p",
        "c",
        role,
        role,
        "completed",
        None,
        "GET",
        "/p",
        "id",
        status,
        1.0,
        4,
        "hash",
        excerpt,
        False,
        (),
        (),
    )


def _context(oracle: TrustedOracle | None = None, probe: Observation | None = None) -> RuleContext:
    baseline = _observation("baseline")
    current_probe = probe or _observation("probe")
    return RuleContext(
        "r", "c", "p", baseline, current_probe, compare(baseline, current_probe), oracle
    )


@pytest.mark.parametrize(
    ("cwe", "kind"),
    [
        ("CWE-89", "sql_semantics"),
        ("CWE-79", "browser_marker"),
        ("CWE-78", "process_marker"),
        ("CWE-22", "file_canary"),
    ],
)
def test_explicit_synthetic_oracle_policy(cwe: str, kind: str) -> None:
    """Test algorithmic positives and contradiction flags with synthetic oracle objects."""
    oracle = TrustedOracle(
        kind, "r", "p", "c", "probe", "synthetic-test-producer", True, True, True, True
    )
    assessment = RULES[cwe](_context(oracle))
    assert assessment.strong_oracle
    assert not assessment.missing_requirements
    assert not assessment.contradictions
    unlinked = RULES[cwe](_context(replace(oracle, test_id="foreign")))
    assert not unlinked.strong_oracle
    assert unlinked.contradictions == ("oracle_invalid_or_unlinked",)
    unattested = RULES[cwe](_context(replace(oracle, attested=False)))
    assert not unattested.strong_oracle
    assert unattested.contradictions == ("oracle_invalid_or_unlinked",)


@pytest.mark.parametrize(
    ("cwe", "probe"),
    [
        ("CWE-89", _observation("probe", 500, "SQL syntax error")),
        ("CWE-79", _observation("probe", 200, "<script>marker</script>")),
        ("CWE-78", replace(_observation("probe", 500), log_excerpts=("execve failed",))),
        (
            "CWE-78",
            replace(_observation("probe", 200, "sh: 1: command not found"), body_sha256="changed"),
        ),
        ("CWE-22", replace(_observation("probe"), body_sha256="different")),
    ],
)
def test_http_and_log_signals_are_weak(cwe: str, probe: Observation) -> None:
    """A SQL error, reflection, shell text or body difference is never proof."""
    assessment = RULES[cwe](_context(probe=probe))
    assert assessment.weak_signals
    assert not assessment.strong_oracle


def test_reflected_xss_in_query_link_remains_detectable() -> None:
    """Query redaction during normalization must not erase reflected script tags."""
    record = ExecutionRecord(
        plan_id="p",
        candidate_id="c",
        test_id="probe",
        role="probe",
        sequence_index=1,
        status="completed",
        request=RequestObservation(method="GET", path="/p", parameter="id"),
        response=ResponseObservation(
            status_code=200,
            elapsed_ms=1.0,
            body_bytes=48,
            body_sha256="different",
            excerpt='<a href="/p?id=<script>marker</script>">hit</a>',
            truncated=False,
        ),
    )
    probe = normalize(record, {})
    assessment = RULES["CWE-79"](_context(probe=probe))
    assert "script_shaped_response" in assessment.weak_signals
    assert not assessment.strong_oracle
