"""Read the checked in, project-owned lab allowlist."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal
from urllib.parse import unquote, urlsplit

from pydantic import Field, ValidationError, field_validator, model_validator

from module_sandbox.schemas.contracts import StrictModel

_FORBIDDEN_MOUNT_TARGET_PREFIXES = (
    "/proc",
    "/sys",
    "/etc",
    "/dev",
    "/var/run",
    "/run",
    "/root",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
)
_FORBIDDEN_HOST_SYSTEM_ROOTS = (
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/var",
    "/usr",
    "/bin",
    "/sbin",
    "/root",
)


def _is_safe_relative_route(value: str) -> bool:
    """Return True if value is a normalized lab-relative HTTP route."""
    decoded = unquote(value)
    parsed = urlsplit(value)
    return not (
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
    )


class _LabEntry(StrictModel):
    """Validated configuration schema for one trusted local lab fixture."""

    build_context: str = Field(min_length=1)
    image_ref: str = Field(min_length=1)
    container_port: int = Field(ge=1, le=65535)
    health_path: str = Field(min_length=2)
    health_expect: str = Field(default="ok", min_length=1, max_length=64)
    health_timeout_seconds: float = Field(default=15.0, gt=0, le=120.0)
    allowed_routes: tuple[str, ...] = Field(min_length=1)
    allowed_route_prefixes: tuple[str, ...] = ()
    allowed_setup_routes: tuple[str, ...] = ()
    allowed_methods: tuple[Literal["GET", "POST"], ...] = Field(min_length=1)
    prebuilt: bool = False
    mem_limit: str = Field(default="128m", pattern=r"^(128|256|384|512|1024|2048)m$")
    tmpfs_size: str = Field(default="8m", pattern=r"^(8|16|32|64|128)m$")
    pids_limit: int = Field(default=64, ge=16, le=512)
    allow_mount: bool = False
    mount_target: str | None = None

    @field_validator("health_path")
    @classmethod
    def _validate_health_path(cls, value: str) -> str:
        """Require a normalized lab-relative health route without authority or query."""
        if not _is_safe_relative_route(value):
            raise ValueError("invalid lab health_path")
        return value

    @field_validator("allowed_routes")
    @classmethod
    def _validate_allowed_routes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Require every exact route in the lab allowlist to be a safe relative path."""
        for route in values:
            if not _is_safe_relative_route(route):
                raise ValueError("invalid lab allowed_routes entry")
        return values

    @field_validator("allowed_route_prefixes")
    @classmethod
    def _validate_allowed_route_prefixes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Require every route prefix to be normalized and end with a trailing slash."""
        for prefix in values:
            if len(prefix) < 2 or not prefix.endswith("/") or not _is_safe_relative_route(prefix):
                raise ValueError("invalid lab allowed_route_prefixes entry")
        return values

    @model_validator(mode="after")
    def _validate_mount_policy(self) -> _LabEntry:
        """Validate container mount_target consistency with allow_mount."""
        if not self.allow_mount:
            if self.mount_target is not None:
                raise ValueError("mount_target requires allow_mount=true")
            return self
        if not self.mount_target:
            raise ValueError("allow_mount=true requires a valid mount_target")
        target = self.mount_target
        if (
            not target.startswith("/")
            or target == "/"
            or "\\" in target
            or re.search(r"[\x00-\x1f\x7f]", target)
            or any(part in {".", ".."} for part in target.split("/"))
        ):
            raise ValueError("invalid lab mount_target")
        posix = PurePosixPath(target).as_posix()
        if any(
            posix == forbidden or posix.startswith(forbidden + "/")
            for forbidden in _FORBIDDEN_MOUNT_TARGET_PREFIXES
        ):
            raise ValueError("mount_target points to a sensitive container path")
        return self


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
    pids_limit: int = 64
    health_timeout_seconds: float = 15.0
    health_expect: str = "ok"
    allow_mount: bool = False
    mount_target: str | None = None
    allowed_route_prefixes: tuple[str, ...] = ()
    allowed_setup_routes: tuple[str, ...] = ()


def validate_mount_source(mount_source: Path) -> Path:
    """Validate a host directory intended for read-only mounting into a lab container.

    Raises:
        ValueError: Path uses traversal, does not exist, is not a directory, or targets a
            filesystem/system root.

    """
    if ".." in mount_source.parts:
        raise ValueError("mount source path must not contain traversal segments")
    try:
        resolved = mount_source.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"mount source does not exist: {mount_source}") from exc
    if not resolved.is_dir():
        raise ValueError("mount source must be an existing directory")
    if resolved == resolved.parent:
        raise ValueError("mount source cannot be a filesystem root")
    normalized = resolved.as_posix().lower().rstrip("/")
    for forbidden in _FORBIDDEN_HOST_SYSTEM_ROOTS:
        if normalized == forbidden or normalized.startswith(forbidden + "/"):
            raise ValueError("mount source cannot target a system directory")
    return resolved


def compute_mount_digest(mount_source: Path) -> str:
    """Compute a bounded deterministic SHA-256 digest of a mounted source tree."""
    hasher = hashlib.sha256()
    count = 0
    for item in sorted(mount_source.rglob("*")):
        if count >= 5000:
            break
        if item.is_file() and not item.is_symlink():
            rel = item.relative_to(mount_source).as_posix()
            size = item.stat().st_size
            hasher.update(f"{rel}:{size}\n".encode())
            count += 1
    return hasher.hexdigest()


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
        lab_id=lab_id,
        build_context=context,
        image_ref=entry.image_ref,
        container_port=entry.container_port,
        health_path=entry.health_path,
        allowed_routes=entry.allowed_routes,
        allowed_methods=entry.allowed_methods,
        config_sha256=digest,
        prebuilt=entry.prebuilt,
        mem_limit=entry.mem_limit,
        tmpfs_size=entry.tmpfs_size,
        pids_limit=entry.pids_limit,
        health_timeout_seconds=entry.health_timeout_seconds,
        health_expect=entry.health_expect,
        allow_mount=entry.allow_mount,
        mount_target=entry.mount_target,
        allowed_route_prefixes=entry.allowed_route_prefixes,
        allowed_setup_routes=entry.allowed_setup_routes,
    )
