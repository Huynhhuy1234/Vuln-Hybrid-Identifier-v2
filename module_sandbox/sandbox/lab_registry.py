"""Read the checked in, project-owned lab allowlist."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlsplit

from pydantic import Field, ValidationError, field_validator

from module_sandbox.schemas.contracts import StrictModel


class _LabEntry(StrictModel):
    """Validated configuration schema for one trusted local lab fixture."""

    build_context: str = Field(min_length=1)
    image_ref: str = Field(min_length=1)
    container_port: int = Field(ge=1, le=65535)
    health_path: str = Field(min_length=2)
    allowed_routes: tuple[str, ...] = Field(min_length=1)
    allowed_methods: tuple[Literal["GET", "POST"], ...] = Field(min_length=1)
    prebuilt: bool = False
    mem_limit: str = Field(default="128m", pattern=r"^(128|256|384|512)m$")
    tmpfs_size: str = Field(default="8m", pattern=r"^(8|16|32|64)m$")

    @field_validator("health_path")
    @classmethod
    def _validate_health_path(cls, value: str) -> str:
        """Require a normalized lab-relative health route without authority or query."""
        decoded = unquote(value)
        parsed = urlsplit(value)
        if (
            not value.startswith("/")
            or value.startswith("//")
            or decoded.startswith("//")
            or "\\" in decoded
            or parsed.scheme
            or parsed.netloc
            or parsed.query
            or parsed.fragment
            or re.search(r"[\x00-\x1f\x7f]", decoded)
            or any(part in {".", ".."} for part in decoded.split("/"))
            or decoded != value
        ):
            raise ValueError("invalid lab health_path")
        return value


class _LabRegistryDocument(StrictModel):
    """Top-level schema for config/labs.yaml."""

    version: Literal["1.0"]
    labs: dict[str, _LabEntry]


@dataclass(frozen=True)
class LabConfig:
    """Immutable trusted configuration for an owned lab fixture."""

    lab_id: str
    build_context: Path
    image_ref: str
    container_port: int
    health_path: str
    allowed_routes: tuple[str, ...]
    allowed_methods: tuple[str, ...]
    config_sha256: str
    prebuilt: bool = False
    mem_limit: str = "128m"
    tmpfs_size: str = "8m"


def get_lab(lab_id: str, registry_path: Path | None = None) -> LabConfig:
    """Resolve only a checked in lab, with its configuration digest.

    Args:
        lab_id: Exact allowlisted lab key.
        registry_path: Optional registry path override for isolated offline tests.

    Raises:
        ValueError: Unknown lab or invalid registry entry.

    """
    registry = registry_path or (Path(__file__).resolve().parents[1] / "config" / "labs.yaml")
    try:
        raw = json.loads(registry.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("lab registry must be a JSON object")
        if raw.get("version") == "1.0" and isinstance(raw.get("labs"), dict):
            if lab_id not in raw["labs"]:
                raise ValueError("unknown or unsupported lab")
        document = _LabRegistryDocument.model_validate(raw)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, ValidationError) as exc:
        raise ValueError(f"invalid lab registry: {type(exc).__name__}") from exc
    if lab_id not in document.labs:
        raise ValueError("unknown or unsupported lab")
    entry = document.labs[lab_id]
    root = Path(__file__).resolve().parents[2]
    labs_root = (root / "labs").resolve()
    context = (root / entry.build_context).resolve()
    if context == labs_root or not context.is_relative_to(labs_root) or not context.is_dir():
        raise ValueError("lab build context is outside trusted labs directory")
    canonical = entry.model_dump(mode="json")
    digest = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return LabConfig(
        lab_id,
        context,
        entry.image_ref,
        entry.container_port,
        entry.health_path,
        entry.allowed_routes,
        entry.allowed_methods,
        digest,
        entry.prebuilt,
        entry.mem_limit,
        entry.tmpfs_size,
    )
