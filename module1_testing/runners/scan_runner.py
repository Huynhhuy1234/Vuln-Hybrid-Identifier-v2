"""Invoke the existing Module 1 CLI once per isolated PHP project."""

from __future__ import annotations

import subprocess
import sys
from json import JSONDecodeError
from pathlib import Path
from typing import Any

from jsonschema.exceptions import ValidationError

from module1_testing.runners.result_parser import read_report

PROJECT_ROOT = Path(__file__).parents[2]


def scan(project: Path, output: Path, mode: str, model: str, models_root: Path) -> dict[str, Any]:
    """Run the production CLI without executing PHP or training artifacts.

    Args:
        project: Validated testcase project directory.
        output: Unique output path under the selected results directory.
        mode: sast-only or hybrid.
        model: PHP model version identifier.
        models_root: Trusted operator-provided artifact root.

    Returns:
        Scanner diagnostics and validated envelope when available.
    """
    if not project.is_dir() or output.exists():
        raise ValueError("Missing testcase project or output path already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, str(PROJECT_ROOT / "main.py"), "scan",
               "--project", str(project), "--output", str(output)]
    if mode == "sast-only":
        command.append("--sast-only")
    else:
        command.extend(["--php-model", model, "--models-root", str(models_root)])
    try:
        completed = subprocess.run(command, cwd=PROJECT_ROOT, capture_output=True,
                                   text=True, timeout=90, check=False)
    except subprocess.TimeoutExpired as error:
        return {"returncode": 2, "stdout": "", "stderr": f"Scan timeout: {error}",
                "report": None}
    report = None
    stderr = completed.stderr
    if completed.returncode == 0 and output.is_file():
        try:
            report = read_report(output)
        except (JSONDecodeError, ValidationError, ValueError) as error:
            stderr += f"\nInvalid Candidate V2 output: {error}"
    elif completed.returncode == 0:
        stderr += "\nScanner reported success without writing Candidate V2 output"
    return {
        "returncode": completed.returncode if report is not None else 2,
        "stdout": completed.stdout, "stderr": stderr, "report": report,
    }
