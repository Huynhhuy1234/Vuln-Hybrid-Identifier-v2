"""Root thin orchestrator and unified per-module entrypoint tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import main as root_main

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_sample_php_project(base: Path) -> Path:
    """Create a tiny PHP project with a direct SQLi taint path."""
    project = base / "sample_php"
    project.mkdir()
    (project / "index.php").write_text(
        "<?php\n$id = $_GET['id'];\nmysqli_query($db, 'SELECT * FROM users WHERE id=' . $id);\n",
        encoding="utf-8",
    )
    return project


def _patch_offline_m3(monkeypatch: pytest.MonkeyPatch) -> None:
    """Inject offline fake runtime/transport into M3 CLI for root orchestrator tests."""
    from module_sandbox.execution.transport import TransportResult
    from module_sandbox.sandbox.lab_registry import LabConfig
    from module_sandbox.schemas.contracts import SandboxMetadata

    class _FakeRuntime:
        def ping(self) -> None:
            return None

        def start(self, lab: LabConfig, run_id: str, mount_source: Path | None = None) -> str:
            return "http://127.0.0.1:4321"

        def healthy(
            self,
            health_path: str,
            timeout_seconds: float,
            health_expect: str = "ok",
        ) -> bool:
            return True

        def logs(self, max_bytes: int, since: object = None) -> bytes:
            return b"GET /index.php"

        def metadata(self, lab: LabConfig) -> SandboxMetadata:
            return SandboxMetadata(
                runtime="docker",
                image_ref=lab.image_ref,
                image_digest="sha256:synthetic",
                lab_config_sha256=lab.config_sha256,
            )

        def stop(self) -> None:
            return None

    class _FakeTransport:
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
            return TransportResult(200, b"ok", 1.0, False, content_type="text/html")

        def close(self) -> None:
            return None

    monkeypatch.setattr("module_sandbox.cli.DockerRuntime", _FakeRuntime)
    monkeypatch.setattr("module_sandbox.cli.HttpxTransport", _FakeTransport)


def test_root_run_end_to_end_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`main.py run` executes M1 -> M2 -> M3 (DI mock) -> M4 and writes all 5 artifacts."""
    _patch_offline_m3(monkeypatch)
    project = _make_sample_php_project(tmp_path)
    out_dir = tmp_path / "run_out"
    code = root_main.main(
        [
            "run",
            "--project",
            str(project),
            "--out-dir",
            str(out_dir),
            "--sast-only",
            "--provider",
            "mock",
        ]
    )
    assert code == 0
    candidates = out_dir / "candidates.json"
    plans = out_dir / "test_plans.json"
    trace = out_dir / "execution_trace.json"
    report_json = out_dir / "verified_report.json"
    report_md = out_dir / "poc_report.md"
    for artifact in (candidates, plans, trace, report_json, report_md):
        assert artifact.is_file(), f"Missing artifact: {artifact.name}"

    assert json.loads(candidates.read_text(encoding="utf-8"))["schema_version"] == "2.0"
    assert json.loads(plans.read_text(encoding="utf-8"))["schema_version"] == "1.0"
    trace_doc = json.loads(trace.read_text(encoding="utf-8"))
    assert trace_doc["execution_mode"] == "docker"
    report_doc = json.loads(report_json.read_text(encoding="utf-8"))
    assert report_doc["schema_version"] == "1.0"
    assert report_doc["summary"]["not_tested"] == 1


@pytest.mark.parametrize(
    ("stop_after", "expected", "absent"),
    [
        ("m1", ["candidates.json"], ["test_plans.json", "execution_trace.json"]),
        ("m2", ["candidates.json", "test_plans.json"], ["execution_trace.json"]),
        (
            "m3",
            ["candidates.json", "test_plans.json", "execution_trace.json"],
            ["verified_report.json", "poc_report.md"],
        ),
    ],
)
def test_root_run_stop_after_halts_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stop_after: str,
    expected: list[str],
    absent: list[str],
) -> None:
    """`--stop-after` halts pipeline execution cleanly at the requested stage."""
    _patch_offline_m3(monkeypatch)
    project = _make_sample_php_project(tmp_path)
    out_dir = tmp_path / f"out_{stop_after}"
    code = root_main.main(
        [
            "run",
            "--project",
            str(project),
            "--out-dir",
            str(out_dir),
            "--sast-only",
            "--stop-after",
            stop_after,
        ]
    )
    assert code == 0
    for name in expected:
        assert (out_dir / name).is_file()
    for name in absent:
        assert not (out_dir / name).exists()


def test_root_run_fail_fast_on_stage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-zero exit code from an earlier stage halts downstream stages immediately."""
    project = _make_sample_php_project(tmp_path)
    out_dir = tmp_path / "fail_fast"
    called: list[str] = []

    def fail_m2(_argv: object) -> int:
        called.append("m2")
        return 2

    def spy_m3(_argv: object) -> int:
        called.append("m3")
        return 0

    monkeypatch.setattr(root_main.m2_cli, "main", fail_m2)
    monkeypatch.setattr(root_main.m3_cli, "main", spy_m3)
    code = root_main.main(
        ["run", "--project", str(project), "--out-dir", str(out_dir), "--sast-only"]
    )
    assert code == 2
    assert called == ["m2"]
    assert (out_dir / "candidates.json").is_file()
    assert not (out_dir / "execution_trace.json").exists()


def test_root_delegation_and_m1_backward_compat(tmp_path: Path) -> None:
    """Root delegates `m1`..`m4` and preserves legacy `scan`, `capabilities`, `languages`."""
    project = _make_sample_php_project(tmp_path)
    legacy_out = tmp_path / "legacy.json"
    m1_out = tmp_path / "m1.json"

    assert root_main.main(["capabilities"]) == 0
    assert root_main.main(["languages", "list"]) == 0
    assert (
        root_main.main(["scan", "--project", str(project), "--output", str(legacy_out), "--sast-only"])
        == 0
    )
    assert (
        root_main.main(
            ["m1", "scan", "--project", str(project), "--output", str(m1_out), "--sast-only"]
        )
        == 0
    )
    assert legacy_out.is_file() and m1_out.is_file()

    with pytest.raises(SystemExit) as m2_help:
        root_main.main(["m2", "run", "--help"])
    assert m2_help.value.code == 0
    with pytest.raises(SystemExit) as m3_help:
        root_main.main(["m3", "run", "--help"])
    assert m3_help.value.code == 0
    with pytest.raises(SystemExit) as m4_help:
        root_main.main(["m4", "run", "--help"])
    assert m4_help.value.code == 0


@pytest.mark.parametrize(
    "module_name",
    ["module_static", "module_ai_agent", "module_sandbox", "module_verification"],
)
def test_all_four_modules_support_python_m_and_direct_main_py(module_name: str) -> None:
    """Every module runs cleanly via `python -m <module>` and `python <module>/main.py`."""
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)

    mod_proc = subprocess.run(
        [sys.executable, "-m", module_name, "--help"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert mod_proc.returncode == 0, mod_proc.stderr

    direct_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / module_name / "main.py"), "--help"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert direct_proc.returncode == 0, direct_proc.stderr
