"""Safe Module 4 CLI behavior."""

import json
import runpy
import sys
from pathlib import Path

import pytest

import module_verification.cli as cli_module
from module_verification.cli import main


def _args(upstream: tuple[Path, Path, Path], output: Path, markdown: Path) -> list[str]:
    return [
        "run",
        "--candidates",
        str(upstream[0]),
        "--plans",
        str(upstream[1]),
        "--traces",
        str(upstream[2]),
        "--output",
        str(output),
        "--markdown",
        str(markdown),
    ]


def test_cli_checked_in_fixtures_report(
    checked_in_fixtures: tuple[Path, Path, Path], tmp_path: Path
) -> None:
    """CLI smoke test against the exact checked-in fixture files."""
    output, markdown = tmp_path / "report.json", tmp_path / "report.md"
    assert main(_args(checked_in_fixtures, output, markdown)) == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["summary"]["not_tested"] == 1
    assert payload["summary"]["verified"] == 0
    assert "Runtime evidence IDs: none" in markdown.read_text(encoding="utf-8")


def test_cli_failure_has_no_output_and_safe_diagnostics(
    upstream: tuple[Path, Path, Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Input and destination errors exit 2 with safe reasons and no partial files."""
    trace = json.loads(upstream[2].read_text(encoding="utf-8"))
    trace["source_scan_id"] = "foreign-secret-value"
    upstream[2].write_text(json.dumps(trace), encoding="utf-8")
    output, markdown = tmp_path / "report.json", tmp_path / "report.md"
    assert main(_args(upstream, output, markdown)) == 2
    stderr = capsys.readouterr().err
    assert "source scan ID" in stderr
    assert "foreign-secret-value" not in stderr
    assert not output.exists() and not markdown.exists()


def test_cli_write_collision_and_os_error(
    checked_in_fixtures: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Destination collisions and OS write errors return exit code 2 safely."""
    same_out = tmp_path / "same.json"
    assert main(_args(checked_in_fixtures, same_out, same_out)) == 2
    assert "identical" in capsys.readouterr().err

    def raise_os_error(*_args: object, **_kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(cli_module, "write_reports", raise_os_error)
    assert main(_args(checked_in_fixtures, tmp_path / "a.json", tmp_path / "a.md")) == 2
    assert "file operation failed" in capsys.readouterr().err


@pytest.mark.parametrize("module_name", ["module_verification", "module_verification.main"])
def test_module_entrypoints(
    checked_in_fixtures: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    module_name: str,
) -> None:
    """Both python -m entrypoints execute cli.main and exit cleanly."""
    output = tmp_path / f"{module_name}.json"
    markdown = tmp_path / f"{module_name}.md"
    monkeypatch.setattr(sys, "argv", [module_name, *_args(checked_in_fixtures, output, markdown)])
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module(module_name, run_name="__main__")
    assert exc_info.value.code == 0
    assert output.exists() and markdown.exists()
