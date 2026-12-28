"""Evidence sanitization and atomic export tests."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from module_sandbox.config.settings import Settings
from module_sandbox.evidence.collector import collect_log
from module_sandbox.evidence.exporter import write_execution
from module_sandbox.input.plan_adapter import ExecutionTask
from module_sandbox.schemas.contracts import ExecutionEnvelope, SandboxMetadata


class LogRuntime:
    """Fake runtime containing auth headers, cookies, JSON secrets, and prior payloads."""

    def logs(self, max_bytes: int) -> bytes:
        """Return synthetic log bytes without Docker."""
        return (
            b"GET /index.php?id=secret token=abc <tag> %3Ctag%3E\n"
            b"Authorization: Bearer eyJ.log.jwt\n"
            b"Authorization: Basic YWRtaW46cGFzcw==\n"
            b"Cookie: sid=c1; phpsessid=c2\n"
            b"Set-Cookie: PHPSESSID=sess99; Path=/; HttpOnly\n"
            b'{"token":"jtok","password":"jpw","secret":"jsec","api_key":"jkey",'
            b'"session":"jsess","phpsessid":"jphp"}\n'
            b"POST body=prior-post-secret prior%2Dpost\x07"
        )


def task() -> ExecutionTask:
    """Create a synthetic scheduled task."""
    return ExecutionTask(
        "plan",
        "candidate",
        "test",
        "probe",
        "GET",
        "/index.php",
        "id",
        "<tag>",
        (),
        (),
        0,
    )


def test_log_redacted_cross_task_and_stable() -> None:
    """No query, Bearer/Basic auth, cookie, JSON secret, or prior payload leaks to evidence."""
    item = collect_log(
        LogRuntime(),
        task(),
        Settings(),
        redact_values=("prior-post-secret", "prior-post"),
    )
    assert item is not None
    for secret in (
        "id=secret",
        "abc",
        "<tag>",
        "%3Ctag%3E",
        "eyJ.log.jwt",
        "YWRtaW46cGFzcw==",
        "c1",
        "c2",
        "sess99",
        "jtok",
        "jpw",
        "jsec",
        "jkey",
        "jsess",
        "jphp",
        "prior-post-secret",
        "prior%2Dpost",
        "\x07",
    ):
        assert secret not in item.excerpt
    second = collect_log(LogRuntime(), task(), Settings())
    assert second is not None
    assert item.evidence_id == second.evidence_id


def test_atomic_export(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A failed replace preserves the previous output and cleans temp files."""
    output = tmp_path / "trace.json"
    output.write_text("previous", encoding="utf-8")
    instant = datetime(2026, 11, 15, tzinfo=UTC)
    envelope = ExecutionEnvelope(
        schema_version="1.0",
        run_id="run-test",
        source_plan_schema_version="1.0",
        source_scan_id="scan",
        lab_id="php-mini-lab",
        execution_mode="dry_run",
        status="completed",
        started_at=instant,
        finished_at=instant,
        sandbox=SandboxMetadata(
            runtime="none",
            image_ref=None,
            image_digest=None,
            lab_config_sha256="abc",
        ),
        records=[],
        evidence=[],
        errors=[],
    )

    def fail_replace(source: Path, destination: Path) -> None:
        """Simulate an atomic replacement failure."""
        raise OSError("synthetic replace failure")

    monkeypatch.setattr("module_sandbox.evidence.exporter.os.replace", fail_replace)
    with pytest.raises(OSError, match="replace failure"):
        write_execution(envelope, output)
    assert output.read_text(encoding="utf-8") == "previous"
    assert list(tmp_path.glob("*.tmp")) == []
    monkeypatch.undo()
    write_execution(envelope, output)
    assert json.loads(output.read_text(encoding="utf-8"))["run_id"] == "run-test"
