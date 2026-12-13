"""Future trusted, offline supplemental-evidence boundary.

The current CLI does not accept or instantiate a provider. A caller must validate
producer identity and lab ownership before constructing a trusted oracle.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

OracleKind = Literal["sql_semantics", "browser_marker", "process_marker", "file_canary"]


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


class MonitoringProvider(Protocol):
    """Supply independently authenticated local telemetry in a future version."""

    def get_oracle(self, run_id: str, plan_id: str, test_id: str) -> TrustedOracle | None:
        """Return validated proof for an exact run, plan and probe."""
