"""Shared language plugin operations for AST indexing and bounded SAST."""

from __future__ import annotations

from pathlib import Path

from module_static.core.contracts import AnalysisResult, Capability
from module_static.languages.index import ProjectIndex, build_index
from module_static.languages.taint import TaintAnalyzer


class SourcePlugin:
    """Implement shared operations while each language owns its identity."""

    language_id: str
    version = "0.1.0"
    ml_enabled = False
    cwes: tuple[str, ...] = ()
    default_model_version = "v1"

    def build_index(
        self, root: Path, files: list[Path], *, deadline: float | None = None
    ) -> ProjectIndex:
        """Index all selected files of this language."""
        return build_index(root, files, self.language_id, plugin=self, deadline=deadline)

    def analyze(self, view: ProjectIndex, *, deadline: float | None = None) -> AnalysisResult:
        """Run bounded source-to-sink analysis."""
        return TaintAnalyzer(
            view, semantics=self.create_taint_semantics(view), deadline=deadline
        ).analyze()

    def index_file(self, view: ProjectIndex, source_file: object) -> None:
        """Index one parsed source file; concrete plugins supply syntax rules."""
        raise NotImplementedError

    def finalize_index(self, view: ProjectIndex) -> None:
        """Complete cross-file resolution after all source files are indexed."""

    def prepare_ml_source(self, source: str) -> str:
        """Prepare source for the shared AST n-gram extractor."""
        return source

    def extract_ml_slices(self, method_source: str, *, base_line: int = 1) -> list[object]:
        """Optionally return sink-driven code slices for slice-based ML schemas."""
        return []

    def extract_ml_features(self, source: str, schema_version: str) -> str:
        """Extract features for the shared ML pipeline; languages may override per schema."""
        from module_static.ml.features.ast_ngrams import extract_features_for_schema

        return extract_features_for_schema(source, self.language_id, schema_version)

    def predict_ml(
        self, view: ProjectIndex, models_root: Path, model_version: str
    ) -> AnalysisResult:
        """Run ML inference for this language; override to plug in a custom model/algorithm."""
        from module_static.ml.predictor import load_model, predict_project

        bundle = load_model(models_root, self.language_id, model_version)
        return predict_project(view, bundle, plugin=self)

    def create_taint_semantics(self, view: ProjectIndex) -> object:
        """Return language-specific taint semantics for the shared engine."""
        raise NotImplementedError

    def capabilities(self) -> list[Capability]:
        """Declare partial static and optional CWE-agnostic binary ML coverage."""
        static = [
            Capability(
                self.language_id,
                f"{self.language_id}-static",
                cwe,
                "partial",
                ("Bounded calls and selected API sinks; dynamic/runtime semantics unresolved",),
            )
            for cwe in self.cwes
        ]
        ml = [
            Capability(
                self.language_id,
                f"{self.language_id}-ml",
                cwe,
                "unsupported",
                ("The binary classifier does not identify a specific CWE",),
            )
            for cwe in self.cwes
        ]
        return static + ml if self.ml_enabled else static
