"""Typed boundaries shared by language and analysis backends."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol


@dataclass(frozen=True)
class Diagnostic:
    """A limitation or error encountered during one scan stage."""

    stage: str
    reason: str
    severity: Literal["info", "warning", "error"] = "warning"
    language: str | None = None
    file_path: str | None = None
    impact: str | None = None


@dataclass(frozen=True)
class Capability:
    """Tested support level for one language, backend, and CWE."""

    language: str
    backend_id: str
    cwe: str
    level: Literal["supported", "partial", "experimental", "unsupported"]
    limitations: tuple[str, ...] = ()


@dataclass
class Finding:
    """An evidence-bearing backend result before deduplication."""

    language: str
    anchor: dict[str, Any]
    cwe_hypotheses: list[dict[str, Any]] = field(default_factory=list)
    analysis_status: Literal["suspected", "incomplete", "unknown_suspicion"] = "suspected"
    signals: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    paths: list[dict[str, Any]] = field(default_factory=list)
    unresolved: list[dict[str, Any]] = field(default_factory=list)
    entry_context: dict[str, Any] | None = None
    provenance: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class AnalysisResult:
    """Findings and diagnostics from one backend."""

    findings: list[Finding] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)


class LanguagePlugin(Protocol):
    """A language-specific project index and analyzer boundary."""

    language_id: str
    version: str
    extensions: tuple[str, ...]
    ml_enabled: bool

    def build_index(self, root: Path, files: list[Path]) -> Any:
        """Parse files and return an opaque language project view."""

    def analyze(self, view: Any) -> AnalysisResult:
        """Analyze the project view for static findings."""

    def capabilities(self) -> list[Capability]:
        """Describe tested detector coverage."""
