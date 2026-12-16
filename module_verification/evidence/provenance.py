"""Conservative classification of execution provenance."""

from __future__ import annotations

import re
from typing import Literal

from module_sandbox.schemas.contracts import ExecutionEnvelope

ProvenanceClass = Literal["synthetic", "offline_mock", "real_lab", "unknown"]

_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def classify_provenance(trace: ExecutionEnvelope) -> ProvenanceClass:
    """Classify execution provenance from attested Module 3 sandbox metadata.

    Returns ``offline_mock`` for dry-runs, ``real_lab`` only when Docker execution
    carries a verified 64-hex ``image_digest`` together with a valid lab config or
    mounted source SHA-256, and ``unknown`` otherwise.
    """
    if trace.execution_mode == "dry_run":
        return "offline_mock"
    if (
        trace.execution_mode == "docker"
        and trace.sandbox.runtime == "docker"
        and isinstance(trace.sandbox.image_digest, str)
        and _IMAGE_DIGEST_RE.fullmatch(trace.sandbox.image_digest)
        and (
            (
                isinstance(trace.sandbox.mounted_source_sha256, str)
                and _SHA256_HEX_RE.fullmatch(trace.sandbox.mounted_source_sha256)
            )
            or (
                isinstance(trace.sandbox.lab_config_sha256, str)
                and _SHA256_HEX_RE.fullmatch(trace.sandbox.lab_config_sha256)
            )
        )
    ):
        return "real_lab"
    return "unknown"
