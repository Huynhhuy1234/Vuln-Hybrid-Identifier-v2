"""Executable entry-point compatibility tests without target execution or API calls."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from module_ai_agent.core.pipeline import run_pipeline
from module_ai_agent.llm.providers import MockProvider
from module_ai_agent.main import main
from module_ai_agent.schemas import PlanEnvelope
from tests.module2.test_contracts import _envelope

REPOSITORY_ROOT = Path(__file__).parents[2]


def _invoke(module: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    """Run a Module 2 entry point in the current virtual environment."""
    environment = os.environ.copy()
    environment.pop("OPENAI_API_KEY", None)
    environment.pop("GEMINI_API_KEY", None)
    return subprocess.run(
        [sys.executable, "-m", module, *arguments],
        cwd=REPOSITORY_ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )


def test_both_module_entry_points_show_help() -> None:
    """All Module 2 invocations expose the same run subcommand and CLI flags."""
    for module in ("module_ai_agent", "module_ai_agent.main", "module_ai_agent.cli"):
        top = _invoke(module, "--help")
        assert top.returncode == 0, top.stderr
        assert "run" in top.stdout
        result = _invoke(module, "run", "--help")
        assert result.returncode == 0, result.stderr
        assert "--candidates" in result.stdout
        assert "--provider" in result.stdout
        assert "gemini" in result.stdout


def test_main_runs_mock_pipeline_and_matches_old_cli(tmp_path: Path) -> None:
    """Both module entry points produce byte-identical validated plans offline."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "a.php").write_text("<?php echo $input;", encoding="utf-8")
    source = tmp_path / "candidates.json"
    source.write_text(json.dumps(_envelope()), encoding="utf-8")
    outputs = (tmp_path / "new.json", tmp_path / "old.json")
    arguments = (
        "run",
        "--candidates",
        str(source),
        "--project",
        str(project),
        "--provider",
        "mock",
    )
    for module, output in zip(
        ("module_ai_agent.main", "module_ai_agent.cli"), outputs, strict=True
    ):
        result = _invoke(module, *arguments, "--output", str(output))
        assert result.returncode == 0, result.stderr
    assert outputs[0].read_bytes() == outputs[1].read_bytes()
    report = PlanEnvelope.model_validate_json(outputs[0].read_text(encoding="utf-8"))
    assert report == run_pipeline(source, project, MockProvider())
    assert report.plans[0].execution_status == "not_executed"
    assert report.plans[0].readiness == "needs_context"


def test_entry_point_exit_codes_and_provider_selection(tmp_path: Path) -> None:
    """Usage errors and explicit keyless OpenAI/Gemini modes fail without fallback."""
    missing = _invoke("module_ai_agent.main", "run")
    assert missing.returncode == 2
    assert "--candidates" in missing.stderr
    source = tmp_path / "bad.json"
    source.write_text('{"schema_version":"3.0"}', encoding="utf-8")
    invalid = _invoke(
        "module_ai_agent.main",
        "run",
        "--candidates",
        str(source),
        "--project",
        str(tmp_path),
        "--output",
        str(tmp_path / "out.json"),
        "--provider",
        "mock",
    )
    assert invalid.returncode == 2
    assert "schema_version" in invalid.stderr
    openai = _invoke(
        "module_ai_agent.main",
        "run",
        "--candidates",
        str(source),
        "--project",
        str(tmp_path),
        "--output",
        str(tmp_path / "out.json"),
        "--provider",
        "openai",
        "--model",
        "test",
    )
    assert openai.returncode == 2
    assert "OPENAI_API_KEY" in openai.stderr
    gemini = _invoke(
        "module_ai_agent.main",
        "run",
        "--candidates",
        str(source),
        "--project",
        str(tmp_path),
        "--output",
        str(tmp_path / "out.json"),
        "--provider",
        "gemini",
    )
    assert gemini.returncode == 2
    assert "GEMINI_API_KEY" in gemini.stderr


def test_main_function_delegates_without_reparsing(tmp_path: Path) -> None:
    """The callable entry point retains the established return-code contract."""
    assert (
        main(
            (
                "run",
                "--candidates",
                str(tmp_path / "missing.json"),
                "--project",
                str(tmp_path),
                "--output",
                str(tmp_path / "out.json"),
            )
        )
        == 2
    )
