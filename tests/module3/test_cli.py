"""CLI live-by-default execution, Docker preflight ping, and mount validation tests."""

import json
from datetime import datetime
from pathlib import Path

import pytest

from module_sandbox.execution.transport import TransportResult
from module_sandbox.main import main
from module_sandbox.sandbox.docker_runtime import DockerRuntimeError
from module_sandbox.sandbox.lab_registry import LabConfig
from module_sandbox.schemas.contracts import SandboxMetadata

FIXTURES = Path(__file__).parent / "fixtures"


class _CliFakeRuntime:
    """Offline runtime fake injected into cli.DockerRuntime."""

    def __init__(self, *, fail_ping: bool = False, fail_start: bool = False) -> None:
        self.fail_ping = fail_ping
        self.fail_start = fail_start
        self.ping_called = 0
        self.mounted_source: Path | None = None

    def ping(self) -> None:
        self.ping_called += 1
        if self.fail_ping:
            raise DockerRuntimeError("Docker daemon unavailable: DockerException")

    def start(self, lab: LabConfig, run_id: str, mount_source: Path | None = None) -> str:
        self.mounted_source = mount_source
        if self.fail_start:
            raise DockerRuntimeError("sandbox startup failed: DockerException")
        return "http://127.0.0.1:4321"

    def healthy(
        self,
        health_path: str,
        timeout_seconds: float,
        health_expect: str = "ok",
    ) -> bool:
        return True

    def logs(self, max_bytes: int, since: datetime | int | None = None) -> bytes:
        return b"GET /index.php?id=123"

    def metadata(self, lab: LabConfig) -> SandboxMetadata:
        return SandboxMetadata(
            runtime="docker",
            image_ref=lab.image_ref,
            image_digest="sha256:synthetic",
            lab_config_sha256=lab.config_sha256,
            mounted_source_sha256="mount-digest" if self.mounted_source else None,
        )

    def stop(self) -> None:
        return None


class _CliFakeTransport:
    """Offline HTTP transport fake injected into cli.HttpxTransport."""

    def open(self) -> None:
        return None

    def request(
        self,
        method: str,
        url: str,
        parameter: str,
        value: str,
        timeout_seconds: float,
        max_response_bytes: int,
        extra_params: dict[str, str] | None = None,
    ) -> TransportResult:
        return TransportResult(
            200,
            b"synthetic-id=" + value.encode(),
            1.0,
            False,
            content_type="text/html; charset=utf-8",
        )

    def close(self) -> None:
        return None


@pytest.mark.parametrize("removed_flag", ["--dry-run", "--allow-docker"])
def test_removed_dry_run_and_allow_docker_flags_rejected(
    tmp_path: Path,
    removed_flag: str,
) -> None:
    """Removed --dry-run and --allow-docker flags are rejected by the CLI parser."""
    with pytest.raises(SystemExit) as error:
        main(
            [
                "run",
                "--plans",
                str(FIXTURES / "plan_ready.json"),
                "--lab",
                "php-mini-lab",
                "--output",
                str(tmp_path / "trace.json"),
                removed_flag,
            ]
        )
    assert error.value.code == 2


def test_docker_ping_failure_fails_fast_without_writing_trace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """When Docker daemon is unavailable, CLI prints a clear stderr error and writes no trace."""
    monkeypatch.setattr("module_sandbox.cli.DockerRuntime", lambda: _CliFakeRuntime(fail_ping=True))
    output = tmp_path / "no_trace.json"
    code = main(
        [
            "run",
            "--plans",
            str(FIXTURES / "plan_ready.json"),
            "--lab",
            "php-mini-lab",
            "--output",
            str(output),
        ]
    )
    assert code == 2
    assert not output.exists()
    captured = capsys.readouterr()
    assert "Docker daemon is not running or unreachable" in captured.err


def test_input_and_blocked_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Input errors return 2 without pinging Docker; blocked envelopes exit 1."""
    fake_runtime = _CliFakeRuntime()
    monkeypatch.setattr("module_sandbox.cli.DockerRuntime", lambda: fake_runtime)
    monkeypatch.setattr("module_sandbox.cli.HttpxTransport", _CliFakeTransport)

    bad_lab_code = main(
        [
            "run",
            "--plans",
            str(FIXTURES / "plan_ready.json"),
            "--lab",
            "unknown-lab",
            "--output",
            str(tmp_path / "out.json"),
        ]
    )
    assert bad_lab_code == 2
    assert fake_runtime.ping_called == 0

    blocked_plans = json.loads((FIXTURES / "plan_ready.json").read_text(encoding="utf-8"))
    blocked_plans["plans"][0]["target"]["route"] = "/forbidden.php"
    blocked_path = tmp_path / "blocked.json"
    blocked_path.write_text(json.dumps(blocked_plans), encoding="utf-8")
    blocked_out = tmp_path / "blocked_trace.json"
    code = main(
        [
            "run",
            "--plans",
            str(blocked_path),
            "--lab",
            "php-mini-lab",
            "--output",
            str(blocked_out),
        ]
    )
    assert code == 1
    assert json.loads(blocked_out.read_text(encoding="utf-8"))["status"] == "blocked"


def test_default_live_execution_and_startup_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default CLI runs live Docker directly when ping succeeds and reports startup failures."""
    monkeypatch.setattr("module_sandbox.cli.HttpxTransport", _CliFakeTransport)
    monkeypatch.setattr("module_sandbox.cli.DockerRuntime", lambda: _CliFakeRuntime())
    live_out = tmp_path / "live.json"
    assert (
        main(
            [
                "run",
                "--plans",
                str(FIXTURES / "plan_ready.json"),
                "--lab",
                "php-mini-lab",
                "--output",
                str(live_out),
            ]
        )
        == 0
    )
    exported_ok = json.loads(live_out.read_text(encoding="utf-8"))
    assert exported_ok["status"] == "completed"
    assert exported_ok["execution_mode"] == "docker"
    assert exported_ok["records"][0]["response"]["content_type"] == "text/html; charset=utf-8"

    monkeypatch.setattr(
        "module_sandbox.cli.DockerRuntime", lambda: _CliFakeRuntime(fail_start=True)
    )
    down_out = tmp_path / "down.json"
    assert (
        main(
            [
                "run",
                "--plans",
                str(FIXTURES / "plan_ready.json"),
                "--lab",
                "php-mini-lab",
                "--output",
                str(down_out),
            ]
        )
        == 1
    )
    exported = json.loads(down_out.read_text(encoding="utf-8"))
    assert exported["status"] == "failed"
    assert exported["errors"] == ["sandbox_startup_failed"]


def test_mount_source_cli_forwarding_and_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """--mount-source works with wp-plugin-lab and is rejected for labs with allow_mount=false."""
    plugin_dir = tmp_path / "my_plugin"
    plugin_dir.mkdir()
    (plugin_dir / "plugin.php").write_text("<?php /* Plugin Name: Demo */", encoding="utf-8")

    # Rejected on php-mini-lab (allow_mount=False) without touching Docker.
    bad_code = main(
        [
            "run",
            "--plans",
            str(FIXTURES / "plan_ready.json"),
            "--lab",
            "php-mini-lab",
            "--mount-source",
            str(plugin_dir),
            "--output",
            str(tmp_path / "bad_mount.json"),
        ]
    )
    assert bad_code == 2

    # Accepted on wp-plugin-lab with mocked runtime.
    wp_plan = json.loads((FIXTURES / "plan_ready.json").read_text(encoding="utf-8"))
    wp_plan["plans"][0]["target"]["route"] = "/wp-admin/admin-ajax.php"
    wp_plan_path = tmp_path / "wp_plan.json"
    wp_plan_path.write_text(json.dumps(wp_plan), encoding="utf-8")

    fake_runtime = _CliFakeRuntime()
    monkeypatch.setattr("module_sandbox.cli.DockerRuntime", lambda: fake_runtime)
    monkeypatch.setattr("module_sandbox.cli.HttpxTransport", _CliFakeTransport)
    wp_out = tmp_path / "wp_trace.json"
    ok_code = main(
        [
            "run",
            "--plans",
            str(wp_plan_path),
            "--lab",
            "wp-plugin-lab",
            "--mount-source",
            str(plugin_dir),
            "--output",
            str(wp_out),
        ]
    )
    assert ok_code == 0
    assert fake_runtime.mounted_source == plugin_dir.resolve()
    assert json.loads(wp_out.read_text(encoding="utf-8"))["sandbox"]["mounted_source_sha256"] == (
        "mount-digest"
    )
