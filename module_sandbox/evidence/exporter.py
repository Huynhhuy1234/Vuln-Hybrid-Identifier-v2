"""Validate and atomically write a Module 3 execution envelope."""

from __future__ import annotations

import json
import os
import tempfile
from importlib.resources import files
from pathlib import Path

from jsonschema import validate

from module_sandbox.schemas.contracts import ExecutionEnvelope


def write_execution(envelope: ExecutionEnvelope, output_path: Path) -> None:
    """Write schema validated JSON using a same-directory atomic replace.

    Args:
        envelope: Strict Pydantic output model.
        output_path: Explicit output file path.

    """
    document = envelope.model_dump(mode="json")
    schema_path = files("module_sandbox.schemas").joinpath("execution_trace.schema.json")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validate(document, schema)
    destination = output_path.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump(document, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
