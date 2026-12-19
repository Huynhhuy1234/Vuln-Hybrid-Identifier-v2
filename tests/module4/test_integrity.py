"""Cross-module identity and evidence reference tests."""

import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from module_sandbox.schemas.contracts import (
    EvidenceItem,
    ExecutionRecord,
    RequestObservation,
    ResponseObservation,
)
from module_verification.input.loader import InputError, load_inputs
from module_verification.validation.integrity import validate_integrity


def _mutate(path: Path, change: Callable[[dict[str, Any]], object]) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document), encoding="utf-8")


def test_valid_chain(upstream: tuple[Path, Path, Path]) -> None:
    """Accept exact IDs across all four identity layers."""
    validate_integrity(load_inputs(*upstream))


@pytest.mark.parametrize(
    ("index", "change", "reason"),
    [
        (1, lambda d: d["plans"].append(d["plans"][0]), "duplicate plan"),
        (1, lambda d: d["source_scan"].update(scan_id="foreign"), "source scan"),
        (
            1,
            lambda d: d["plans"][0].update(candidate_id="CAND-FFFFFFFFFFFFFFFF"),
            "missing candidate",
        ),
        (
            1,
            lambda d: d["plans"][0]["evidence_catalog"].append(
                d["plans"][0]["evidence_catalog"][0]
            ),
            "duplicate plan evidence",
        ),
        (
            1,
            lambda d: d["plans"][0]["evidence_catalog"][0].update(kind="foreign"),
            "plan evidence differs",
        ),
        (2, lambda d: d.update(source_scan_id=None), "source scan"),
        (2, lambda d: d["records"][0].update(test_id="TEST-999"), "orphan trace test"),
        (2, lambda d: d["records"][0].update(role="setup"), "role mismatch"),
        (2, lambda d: d["records"][0].update(evidence_ids=["missing"]), "orphan runtime evidence"),
        (
            2,
            lambda d: d["records"][0].update(
                request={"method": "GET", "path": "/foreign", "parameter": "id"}
            ),
            "request differs",
        ),
        (2, lambda d: d.update(started_at="2026-01-01T00:00:00"), "timestamps"),
        (2, lambda d: d.update(started_at="2026-01-01T00:00:05Z"), "reversed"),
        (2, lambda d: d.update(run_id="token=secret"), "unsafe or missing"),
        (
            2,
            lambda d: (
                d["records"][0].update(sequence_index=2),
                d["records"][1].update(sequence_index=1),
            ),
            "precedes baseline",
        ),
        (2, lambda d: d["records"][1].update(sequence_index=0), "duplicate sequence"),
    ],
)
def test_invalid_links(
    upstream: tuple[Path, Path, Path],
    index: int,
    change: Callable[[dict[str, Any]], object],
    reason: str,
) -> None:
    """Reject foreign identities, ordering errors and orphan references."""
    _mutate(upstream[index], change)
    with pytest.raises(InputError, match=reason):
        validate_integrity(load_inputs(*upstream))


def test_candidate_id_and_bidirectional_catalog_checks(
    upstream: tuple[Path, Path, Path],
) -> None:
    """Enforce safe candidate IDs, reject fabricated catalog fields and allow non-ready subsets."""
    base = load_inputs(*upstream)
    bad_cand = base.candidates.candidates[0].model_copy(update={"id": "CAND-01;evil"})
    with pytest.raises(InputError, match="candidate ID"):
        validate_integrity(
            replace(
                base,
                candidates=base.candidates.model_copy(update={"candidates": [bad_cand]}),
            )
        )
    plan0 = base.plans.plans[0]
    fabricated_item = plan0.evidence_catalog[0].model_copy(update={"file_path": "evil.php"})
    bad_plan = plan0.model_copy(
        update={"evidence_catalog": [fabricated_item, plan0.evidence_catalog[1]]}
    )
    with pytest.raises(InputError, match="plan evidence differs"):
        validate_integrity(replace(base, plans=base.plans.model_copy(update={"plans": [bad_plan]})))
    subset_plan = plan0.model_copy(
        update={
            "readiness": "needs_context",
            "evidence_catalog": [plan0.evidence_catalog[1]],
            "reasoning": plan0.reasoning.model_copy(
                update={"supporting_evidence_ids": ["ev-sink"]}
            ),
            "test_cases": [],
        }
    )
    skip_record = ExecutionRecord(
        plan_id=plan0.plan_id,
        candidate_id=plan0.candidate_id,
        test_id=None,
        role=None,
        sequence_index=None,
        status="skipped",
        reason_code="needs_context",
        source_evidence_ids=["ev-sink"],
    )
    validate_integrity(
        replace(
            base,
            plans=base.plans.model_copy(update={"plans": [subset_plan]}),
            traces=base.traces.model_copy(update={"records": [skip_record]}),
        )
    )


def test_plan_level_record_and_runtime_state_invariants(
    upstream: tuple[Path, Path, Path],
) -> None:
    """Reject orphan plan-level records, dry-run completions and shared runtime evidence."""
    base = load_inputs(*upstream)
    plan0 = base.plans.plans[0]
    orphan_plan_skip = ExecutionRecord(
        plan_id=plan0.plan_id,
        candidate_id=plan0.candidate_id,
        test_id=None,
        role=None,
        sequence_index=None,
        status="skipped",
        source_evidence_ids=["ev-orphan"],
    )
    with pytest.raises(InputError, match="orphan source evidence"):
        validate_integrity(
            replace(base, traces=base.traces.model_copy(update={"records": [orphan_plan_skip]}))
        )
    malformed_plan_skip = orphan_plan_skip.model_copy(
        update={
            "source_evidence_ids": [],
            "request": RequestObservation(method="GET", path="/index.php", parameter="id"),
        }
    )
    with pytest.raises(InputError, match="malformed plan-level skip record"):
        validate_integrity(
            replace(base, traces=base.traces.model_copy(update={"records": [malformed_plan_skip]}))
        )
    completed_no_http = base.traces.records[0].model_copy(update={"status": "completed"})
    with pytest.raises(InputError, match="completed test lacks HTTP observation"):
        validate_integrity(
            replace(
                base,
                traces=base.traces.model_copy(
                    update={"records": [completed_no_http, base.traces.records[1]]}
                ),
            )
        )
    req = RequestObservation(method="GET", path="/index.php", parameter="id")
    resp = ResponseObservation(
        status_code=200,
        elapsed_ms=1.0,
        body_bytes=2,
        body_sha256="ab",
        excerpt="ok",
        truncated=False,
    )
    completed_in_dry_run = base.traces.records[0].model_copy(
        update={"status": "completed", "request": req, "response": resp}
    )
    with pytest.raises(InputError, match="dry run contains completed test"):
        validate_integrity(
            replace(
                base,
                traces=base.traces.model_copy(
                    update={"records": [completed_in_dry_run, base.traces.records[1]]}
                ),
            )
        )
    log_item = EvidenceItem(
        evidence_id="LOG-1", kind="application_log", excerpt="ok", truncated=False
    )
    docker_trace = base.traces.model_copy(
        update={
            "execution_mode": "docker",
            "sandbox": base.traces.sandbox.model_copy(update={"runtime": "docker"}),
            "evidence": [log_item],
        }
    )
    with pytest.raises(InputError, match="unreferenced runtime evidence"):
        validate_integrity(replace(base, traces=docker_trace))
    shared_a = base.traces.records[0].model_copy(
        update={"status": "completed", "request": req, "response": resp, "evidence_ids": ["LOG-1"]}
    )
    shared_b = base.traces.records[1].model_copy(
        update={"status": "completed", "request": req, "response": resp, "evidence_ids": ["LOG-1"]}
    )
    with pytest.raises(InputError, match="multiple records"):
        validate_integrity(
            replace(base, traces=docker_trace.model_copy(update={"records": [shared_a, shared_b]}))
        )


@pytest.mark.parametrize("probe_count", [2, 3])
def test_multi_probe_ready_plans_accepted(
    upstream: tuple[Path, Path, Path], probe_count: int
) -> None:
    """Ready plans with 1 baseline and 2-3 security_probe cases pass integrity validation."""
    from module_ai_agent.schemas.contracts import TestCase

    base = load_inputs(*upstream)
    plan0 = base.plans.plans[0]
    probe_ev_ids = list(plan0.test_cases[1].evidence_ids)
    cases = [plan0.test_cases[0]]
    records = [base.traces.records[0]]
    for idx in range(1, probe_count + 1):
        test_id = f"TEST-{idx + 1:03d}"
        cases.append(
            TestCase(
                test_id=test_id,
                kind="security_probe",
                input={"id": f"probe-{idx}"},
                expected_observation=f"Probe {idx}",
                evidence_ids=probe_ev_ids,
            )
        )
        records.append(
            base.traces.records[1].model_copy(
                update={
                    "test_id": test_id,
                    "sequence_index": idx,
                    "source_evidence_ids": probe_ev_ids,
                }
            )
        )
    updated_plan = plan0.model_copy(update={"test_cases": cases})
    validate_integrity(
        replace(
            base,
            plans=base.plans.model_copy(update={"plans": [updated_plan]}),
            traces=base.traces.model_copy(update={"records": records}),
        )
    )


def test_ready_plan_rejects_more_than_three_probes(upstream: tuple[Path, Path, Path]) -> None:
    """Ready plans with 4 security_probe cases (5 total) are rejected."""
    from module_ai_agent.schemas.contracts import TestCase

    base = load_inputs(*upstream)
    plan0 = base.plans.plans[0]
    probe_ev_ids = list(plan0.test_cases[1].evidence_ids)
    cases = [plan0.test_cases[0]]
    for idx in range(1, 5):
        cases.append(
            TestCase(
                test_id=f"TEST-{idx + 1:03d}",
                kind="security_probe",
                input={"id": f"probe-{idx}"},
                expected_observation=f"Probe {idx}",
                evidence_ids=probe_ev_ids,
            )
        )
    updated_plan = plan0.model_copy(update={"test_cases": cases})
    with pytest.raises(InputError, match="one baseline and one to three probes"):
        validate_integrity(
            replace(base, plans=base.plans.model_copy(update={"plans": [updated_plan]}))
        )
