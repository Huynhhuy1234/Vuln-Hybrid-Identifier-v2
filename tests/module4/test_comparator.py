"""Baseline comparison quality and difference tests."""

from dataclasses import replace

from module_verification.evidence.comparator import compare
from module_verification.evidence.normalizer import Observation


def _observation(role: str, status_code: int = 200) -> Observation:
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
        status_code,
        2.0,
        10,
        "abc",
        "safe",
        False,
        (),
        (),
    )


def test_status_and_hash_change() -> None:
    """Expose differences as facts, never as proof."""
    baseline = _observation("baseline")
    probe = replace(_observation("probe", 500), body_sha256="def")
    result = compare(baseline, probe)
    assert result.comparable
    assert result.status_changed and result.body_hash_changed


def test_missing_failed_and_truncated() -> None:
    """Essential missing or partial observations reduce comparability."""
    baseline = _observation("baseline")
    assert "missing_baseline" in compare(None, _observation("probe")).reasons
    assert (
        "probe_not_completed"
        in compare(baseline, replace(_observation("probe"), status="failed")).reasons
    )
    assert (
        "truncated_capture"
        in compare(baseline, replace(_observation("probe"), truncated=True)).reasons
    )
    assert (
        "different_target"
        in compare(baseline, replace(_observation("probe"), path="/other")).reasons
    )
