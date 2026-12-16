"""Concrete PHP project plugin registration."""

import tree_sitter_php
from tree_sitter import Language, Parser

from module_static.languages.index import ProjectIndex, SourceFile
from module_static.languages.php import indexer
from module_static.languages.php.taint import PhpTaintSemantics
from module_static.languages.plugin import SourcePlugin


class PhpPlugin(SourcePlugin):
    """Parse and analyze PHP project files with PHP-specific semantics."""

    language_id = "php"
    extensions = (".php",)
    cwes = ("CWE-79", "CWE-89", "CWE-78", "CWE-22")
    ml_enabled = True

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

    def prepare_ml_source(self, source: str) -> str:
        """Mask HTML comments and ensure bare PHP method snippets parse as PHP AST."""
        from module_static.languages.php.ml import mask_html_comments

        masked = mask_html_comments(source)
        if masked.strip() and "<?" not in masked:
            return f"<?php\n{masked}"
        return masked


def create_plugin() -> PhpPlugin:
    """Create the built-in PHP plugin for discovery."""
    return PhpPlugin()
