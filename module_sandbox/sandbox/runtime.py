"""Injectable sandbox lifecycle interface."""

from __future__ import annotations

from typing import Protocol

from module_sandbox.sandbox.lab_registry import LabConfig
from module_sandbox.schemas.contracts import SandboxMetadata


class SandboxRuntime(Protocol):
    """Own only resources created for one local run."""

    def start(self, lab: LabConfig, run_id: str) -> str:
        """Start the lab and return its loopback base URL."""

    def healthy(self, health_path: str, timeout_seconds: float) -> bool:
        """Wait for the owned lab's health endpoint."""

    def logs(self, max_bytes: int) -> bytes:
        """Return a bounded tail of application logs."""

    def metadata(self, lab: LabConfig) -> SandboxMetadata:
        """Return immutable image and lab provenance."""

    def stop(self) -> None:
        """Remove resources owned by the current run."""
