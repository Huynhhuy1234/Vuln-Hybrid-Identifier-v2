"""Full offline pipeline tests with fake sandbox and transport."""

import json
from pathlib import Path

import httpx
import pytest

from module_sandbox.config.settings import Settings
from module_sandbox.core.pipeline import RunOptions, run_pipeline
from module_sandbox.execution.transport import HttpxTransport, TransportResult
from module_sandbox.input.plan_loader import load_plans
from module_sandbox.sandbox.lab_registry import LabConfig
from module_sandbox.schemas.contracts import SandboxMetadata

FIXTURES = Path(__file__).parent / "fixtures"


class FakeRuntime:
    """Track lifecycle without a Docker daemon."""

    def __init__(
        self,
        *,
        healthy: bool = True,
        fail_start: bool = False,
        fail_logs: bool = False,
        fail_stop: bool = False,
    ) -> None:
        """Choose health, log, cleanup, and startup behavior."""
        self.is_healthy = healthy
        self.fail_start = fail_start
        self.fail_logs = fail_logs
        self.fail_stop = fail_stop
        self.started = 0
        self.stopped = 0

    def start(self, lab: LabConfig, run_id: str) -> str:
        """Return a synthetic owned loopback endpoint."""
        self.started += 1
        if self.fail_start:
            raise RuntimeError("synthetic Docker error")
        return "http://127.0.0.1:4321"

    def healthy(self, health_path: str, timeout_seconds: float) -> bool:
        """Return configured health state."""
        return self.is_healthy

    def logs(self, max_bytes: int) -> bytes:
        """Return a short synthetic application log or simulate log failure."""
        if self.fail_logs:
            raise RuntimeError("synthetic log error")
        return b"GET /index.php?id=private token=secret"

    def metadata(self, lab: LabConfig) -> SandboxMetadata:
        """Report synthetic image provenance."""
        return SandboxMetadata(
            runtime="docker",
            image_ref=lab.image_ref,
            image_digest="sha256:synthetic",
            lab_config_sha256=lab.config_sha256,
        )

    def stop(self) -> None:
        """Record cleanup even after failure."""
        self.stopped += 1
        if self.fail_stop:
            raise RuntimeError("synthetic cleanup error")


class FakeTransport:
    """Return a controlled sequence of offline HTTP responses."""

    def __init__(self, fail_baseline: bool = False) -> None:
        """Choose whether the baseline times out."""
        self.fail_baseline = fail_baseline
        self.values: list[str] = []
        self.opened = 0
        self.closed = 0

    def open(self) -> None:
        """Start a per-plan session."""
        self.opened += 1

    def request(
        self,
        method: str,
        url: str,
        parameter: str,
        value: str,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> TransportResult:
        """Record task order, optionally simulating a timeout."""
        self.values.append(value)
        if self.fail_baseline and len(self.values) == 1:
            raise httpx.ReadTimeout("late")
        return TransportResult(200, b"token=secret " + value.encode(), 1, False)

    def close(self) -> None:
        """Discard the per-plan session."""
        self.closed += 1


def _write_multi_plan_fixture(
    destination: Path,
    *,
    mixed: bool,
) -> Path:
    """Create a multi-plan envelope derived from real Module 2 fixtures."""
    ready = json.loads((FIXTURES / "plan_ready.json").read_text(encoding="utf-8"))
    needs_ctx = json.loads((FIXTURES / "plan_needs_context.json").read_text(encoding="utf-8"))

    plan_a = json.loads(json.dumps(ready["plans"][0]))
    plan_a["plan_id"] = "PLAN-000000000000000A"
    plan_a["candidate_id"] = "CAND-000000000000000A"

    plan_b = json.loads(json.dumps(ready["plans"][0]))
    plan_b["plan_id"] = "PLAN-000000000000000B"
    plan_b["candidate_id"] = "CAND-000000000000000B"

    if not mixed:
        envelope = {**ready, "plans": [plan_a, plan_b]}
    else:
        plan_ctx = json.loads(json.dumps(needs_ctx["plans"][0]))
        plan_ctx["plan_id"] = "PLAN-0000000000000000"
        plan_ctx["candidate_id"] = "CAND-0000000000000000"

        plan_blocked = json.loads(json.dumps(ready["plans"][0]))
        plan_blocked["plan_id"] = "PLAN-000000000000000C"
        plan_blocked["candidate_id"] = "CAND-000000000000000C"
        plan_blocked["target"]["route"] = "//evil.invalid/index.php"

        envelope = {**ready, "plans": [plan_ctx, plan_a, plan_blocked, plan_b]}

    destination.write_text(json.dumps(envelope), encoding="utf-8")
    return destination


def test_dry_run_never_uses_runtime(tmp_path: Path) -> None:
    """Explicit offline RunOptions(allow_docker=False, dry_run=True) skips without Docker."""
    runtime, transport = FakeRuntime(), FakeTransport()
    output = tmp_path / "trace.json"
    envelope = run_pipeline(
        FIXTURES / "plan_ready.json",
        "php-mini-lab",
        output,
        runtime,
        transport,
        RunOptions(allow_docker=False, dry_run=True, run_id="run-dry"),
    )
    assert [item.reason_code for item in envelope.records] == ["dry_run", "dry_run"]
    assert envelope.evidence == []
    assert runtime.started == runtime.stopped == transport.opened == 0
    assert json.loads(output.read_text(encoding="utf-8"))["source_scan_id"] == "synthetic-scan-001"


def test_setup_baseline_probe_sequence_and_prerequisite_gating(tmp_path: Path) -> None:
    """HTTP_SETUP runs before baseline/probe, propagates failure, and UNSATISFIED skips plan."""
    ready = json.loads((FIXTURES / "plan_ready.json").read_text(encoding="utf-8"))
    ready["plans"][0]["prerequisites"] = ["HTTP_SETUP:GET /index.php id=init"]
    setup_plan = tmp_path / "setup_plan.json"
    setup_plan.write_text(json.dumps(ready), encoding="utf-8")

    transport = FakeTransport()
    envelope = run_pipeline(
        setup_plan,
        "php-mini-lab",
        tmp_path / "setup_ok.json",
        FakeRuntime(),
        transport,
        RunOptions(allow_docker=True, dry_run=False),
    )
    assert envelope.status == "completed"
    assert [r.role for r in envelope.records] == ["setup", "baseline", "probe"]
    assert transport.values == ["init", "123", "<tag>"]

    # If setup times out, both baseline and probe are skipped with dependency_failed.
    failing_transport = FakeTransport(fail_baseline=True)
    failed_env = run_pipeline(
        setup_plan,
        "php-mini-lab",
        tmp_path / "setup_fail.json",
        FakeRuntime(),
        failing_transport,
        RunOptions(allow_docker=True, dry_run=False),
    )
    assert failed_env.status == "failed"
    assert [r.reason_code for r in failed_env.records] == [
        "request_timeout",
        "dependency_failed",
        "dependency_failed",
    ]

    # UNSATISFIED prerequisite skips plan cleanly without starting runtime.
    ready["plans"][0]["prerequisites"] = ["UNSATISFIED: requires admin session"]
    unsat_plan = tmp_path / "unsat_plan.json"
    unsat_plan.write_text(json.dumps(ready), encoding="utf-8")
    runtime = FakeRuntime()
    unsat_env = run_pipeline(
        unsat_plan,
        "php-mini-lab",
        tmp_path / "unsat.json",
        runtime,
        FakeTransport(),
        RunOptions(allow_docker=True, dry_run=False),
    )
    assert unsat_env.status == "completed"
    assert unsat_env.records[0].status == "skipped"
    assert unsat_env.records[0].reason_code == "prerequisite_unsatisfied"
    assert runtime.started == 0


def test_live_fake_preserves_order_provenance_and_redaction(tmp_path: Path) -> None:
    """Baseline and probe observations preserve IDs and sanitize evidence."""
    runtime, transport = FakeRuntime(), FakeTransport()
    envelope = run_pipeline(
        FIXTURES / "plan_ready.json",
        "php-mini-lab",
        tmp_path / "trace.json",
        runtime,
        transport,
        RunOptions(allow_docker=True, dry_run=False, run_id="run-test"),
    )
    assert transport.values == ["123", "<tag>"]
    assert (runtime.started, runtime.stopped, transport.opened, transport.closed) == (1, 1, 1, 1)
    assert [record.status for record in envelope.records] == ["completed", "completed"]
    assert envelope.records[1].source_evidence_ids == ["ev-sink"]
    assert envelope.sandbox.image_digest == "sha256:synthetic"
    assert "verified" not in envelope.model_dump_json()
    assert "secret" not in envelope.model_dump_json()
    assert all("<tag>" not in item.excerpt for item in envelope.evidence)
    assert envelope.records[1].response is not None
    assert "<tag>" in envelope.records[1].response.excerpt


def test_dependency_timeout_skips_probe_and_marks_run_failed(tmp_path: Path) -> None:
    """A failed baseline skips the probe and marks a 0-completed run as failed."""
    transport = FakeTransport(fail_baseline=True)
    envelope = run_pipeline(
        FIXTURES / "plan_ready.json",
        "php-mini-lab",
        tmp_path / "trace.json",
        FakeRuntime(),
        transport,
        RunOptions(allow_docker=True, dry_run=False),
    )
    assert transport.values == ["123"]
    assert envelope.status == "failed"
    assert [item.reason_code for item in envelope.records] == [
        "request_timeout",
        "dependency_failed",
    ]


def test_unhealthy_and_start_failure_preserve_mixed_plans(tmp_path: Path) -> None:
    """Infrastructure failures preserve rejected plans in original order and record codes."""
    mixed_path = _write_multi_plan_fixture(tmp_path / "mixed.json", mixed=True)
    cases = [
        (FakeRuntime(healthy=False), "sandbox_unhealthy"),
        (FakeRuntime(fail_start=True), "sandbox_startup_failed"),
    ]
    for runtime, expected_code in cases:
        envelope = run_pipeline(
            mixed_path,
            "php-mini-lab",
            tmp_path / f"trace-{expected_code}.json",
            runtime,
            FakeTransport(),
            RunOptions(allow_docker=True, dry_run=False),
        )
        assert envelope.status == "failed"
        assert envelope.errors == [expected_code]
        assert runtime.stopped == 1
        assert all(item.response is None for item in envelope.records)
        assert [(item.plan_id, item.status, item.reason_code) for item in envelope.records] == [
            ("PLAN-0000000000000000", "skipped", "needs_context"),
            ("PLAN-000000000000000A", "skipped", "infrastructure_failure"),
            ("PLAN-000000000000000A", "skipped", "infrastructure_failure"),
            ("PLAN-000000000000000C", "blocked", "unsafe_route"),
            ("PLAN-000000000000000B", "skipped", "infrastructure_failure"),
            ("PLAN-000000000000000B", "skipped", "infrastructure_failure"),
        ]


def test_multi_plan_cookie_session_isolation(tmp_path: Path) -> None:
    """Cookies established during Plan A do not carry over into Plan B."""
    two_plans = _write_multi_plan_fixture(tmp_path / "two_ready.json", mixed=False)
    seen_cookies: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_cookies.append(request.headers.get("cookie"))
        if len(seen_cookies) == 1:
            return httpx.Response(200, content=b"ok", headers={"set-cookie": "sid=plan-a"})
        return httpx.Response(200, content=b"ok")

    transport = HttpxTransport(transport=httpx.MockTransport(handler))
    envelope = run_pipeline(
        two_plans,
        "php-mini-lab",
        tmp_path / "trace.json",
        FakeRuntime(),
        transport,
        RunOptions(allow_docker=True, dry_run=False),
    )
    assert envelope.status == "completed"
    assert seen_cookies == [None, "sid=plan-a", None, None]


def test_run_deadline_mid_run(tmp_path: Path) -> None:
    """Exhausting the run deadline after baseline skips remaining tasks with run_deadline."""
    ticks = iter([0.0, 1.0, 5.0, 61.0])
    envelope = run_pipeline(
        FIXTURES / "plan_ready.json",
        "php-mini-lab",
        tmp_path / "trace.json",
        FakeRuntime(),
        FakeTransport(),
        RunOptions(
            allow_docker=True,
            dry_run=False,
            settings=Settings(run_timeout_seconds=60.0),
            monotonic=lambda: next(ticks, 61.0),
        ),
    )
    assert envelope.status == "completed"
    assert [item.status for item in envelope.records] == ["completed", "skipped"]
    assert envelope.records[1].reason_code == "run_deadline"


def test_evidence_collection_and_cleanup_failures(tmp_path: Path) -> None:
    """Log collection and cleanup errors surface explicitly in envelope.errors."""
    log_fail = run_pipeline(
        FIXTURES / "plan_ready.json",
        "php-mini-lab",
        tmp_path / "log_fail.json",
        FakeRuntime(fail_logs=True),
        FakeTransport(),
        RunOptions(allow_docker=True, dry_run=False),
    )
    assert log_fail.status == "failed"
    assert "evidence_collection_failed" in log_fail.errors
    assert log_fail.records[0].status == "failed"
    assert log_fail.records[0].reason_code == "evidence_incomplete"
    assert log_fail.records[1].reason_code == "dependency_failed"

    stop_fail = run_pipeline(
        FIXTURES / "plan_ready.json",
        "php-mini-lab",
        tmp_path / "stop_fail.json",
        FakeRuntime(fail_stop=True),
        FakeTransport(),
        RunOptions(allow_docker=True, dry_run=False),
    )
    assert stop_fail.status == "failed"
    assert stop_fail.errors == ["sandbox_cleanup_failed"]


def test_already_executed_plan_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Plans whose execution_status is not 'not_executed' are blocked without Docker."""
    loaded = load_plans(FIXTURES / "plan_ready.json", Settings())
    loaded.plans[0].execution_status = "executed"  # type: ignore[assignment]
    monkeypatch.setattr("module_sandbox.core.pipeline.load_plans", lambda path, settings: loaded)
    runtime = FakeRuntime()
    envelope = run_pipeline(
        FIXTURES / "plan_ready.json",
        "php-mini-lab",
        tmp_path / "already.json",
        runtime,
        FakeTransport(),
        RunOptions(allow_docker=True, dry_run=False),
    )
    assert envelope.status == "blocked"
    assert envelope.records[0].status == "blocked"
    assert envelope.records[0].reason_code == "already_executed"
    assert runtime.started == 0


def test_missing_context_never_starts_runtime(tmp_path: Path) -> None:
    """No runnable plan means no sandbox creation even in opted in mode."""
    runtime = FakeRuntime()
    envelope = run_pipeline(
        FIXTURES / "plan_needs_context.json",
        "php-mini-lab",
        tmp_path / "trace.json",
        runtime,
        FakeTransport(),
        RunOptions(allow_docker=True, dry_run=False),
    )
    assert envelope.records[0].reason_code == "needs_context"
    assert runtime.started == 0
