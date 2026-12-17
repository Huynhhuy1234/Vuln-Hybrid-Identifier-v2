"""Concrete PHP project plugin registration."""

import tree_sitter_php
from tree_sitter import Language, Parser

from module_static.core.contracts import AnalysisResult
from module_static.languages.index import ProjectIndex, SourceFile
from module_static.languages.php import indexer
from module_static.languages.php.patterns import PATTERN_CWES, run_php_pattern_rules
from module_static.languages.php.specs_loader import load_php_specs
from module_static.languages.php.taint import PhpTaintSemantics
from module_static.languages.plugin import SourcePlugin
from module_static.languages.taint import TaintAnalyzer


class PhpPlugin(SourcePlugin):
    """Parse and analyze PHP project files with config-driven taint and AST pattern rules."""

    language_id = "php"
    extensions = (".php",)
    cwes = tuple(sorted(set(load_php_specs().supported_cwes) | set(PATTERN_CWES)))
    ml_enabled = True
    default_model_version = "php_v4_slice_et"

    def create_parser(self) -> Parser:
        """Create the PHP Tree-sitter parser on demand."""
        return Parser(Language(tree_sitter_php.language_php()))

    def index_file(self, view: ProjectIndex, source_file: SourceFile) -> None:
        """Index one PHP file."""
        indexer.index_file(view, source_file)

    def finalize_index(self, view: ProjectIndex) -> None:
        """Resolve literal PHP includes after all files are indexed."""
        indexer.finalize_index(view)

    def create_taint_semantics(self, view: ProjectIndex) -> PhpTaintSemantics:
        """Select PHP source, sink, and call semantics."""
        return PhpTaintSemantics(view)

    def analyze(self, view: ProjectIndex, *, deadline: float | None = None) -> AnalysisResult:
        """Run config-driven bounded taint analysis plus modular PHP/WordPress pattern rules."""
        taint_result = TaintAnalyzer(
            view, semantics=self.create_taint_semantics(view), deadline=deadline
        ).analyze()
        pattern_result = run_php_pattern_rules(view)
        return AnalysisResult(
            findings=[*taint_result.findings, *pattern_result.findings],
            diagnostics=[*taint_result.diagnostics, *pattern_result.diagnostics],
        )

    def prepare_ml_source(self, source: str) -> str:
        """Mask HTML comments and ensure bare PHP method snippets parse as PHP AST."""
        from module_static.languages.php.ml import mask_html_comments

        masked = mask_html_comments(source)
        if masked.strip() and "<?" not in masked:
            return f"<?php\n{masked}"
        return masked

    def extract_ml_slices(self, method_source: str, *, base_line: int = 1) -> list[object]:
        """Extract VulEye-inspired sink-driven backward slices for PHP ML schemas."""
        from module_static.ml.slicer import extract_php_sink_slices

        return extract_php_sink_slices(method_source, base_line=base_line)


def create_plugin() -> PhpPlugin:
    """Create the built-in PHP plugin for discovery."""
    return PhpPlugin()
