"""Conservative classification of execution provenance."""

from __future__ import annotations

from typing import Literal

from module_sandbox.schemas.contracts import ExecutionEnvelope

ProvenanceClass = Literal["synthetic", "offline_mock", "real_lab", "unknown"]


def classify_provenance(trace: ExecutionEnvelope) -> ProvenanceClass:
    """Classify only what the Module 3 contract itself can establish.

    Docker metadata records an execution claim but has no independent attestation.
    A future trusted provider may authenticate a real lab run separately.
    """
    if trace.execution_mode == "dry_run":
        return "offline_mock"
    return "unknown"
