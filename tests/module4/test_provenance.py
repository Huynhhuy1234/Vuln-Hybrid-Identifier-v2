"""Execution provenance tests."""

from pathlib import Path

from module_verification.evidence.provenance import classify_provenance
from module_verification.input.loader import load_inputs


def test_dry_run_is_offline_mock(upstream: tuple[Path, Path, Path]) -> None:
    """A dry-run cannot be misclassified as real lab evidence."""
    trace = load_inputs(*upstream).traces
    assert classify_provenance(trace) == "offline_mock"
    docker_trace = trace.model_copy(update={"execution_mode": "docker"})
    assert classify_provenance(docker_trace) == "unknown"
