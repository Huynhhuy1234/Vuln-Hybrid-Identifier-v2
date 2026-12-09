"""Concrete Java project plugin registration."""

import tree_sitter_java
from tree_sitter import Language, Parser

from module_static.languages.index import ProjectIndex, SourceFile
from module_static.languages.java import indexer
from module_static.languages.java.taint import JavaTaintSemantics
from module_static.languages.plugin import SourcePlugin


class JavaPlugin(SourcePlugin):
    """Parse and analyze Java project files with Java-specific semantics."""

    language_id = "java"
    extensions = (".java",)
    cwes = ("CWE-79", "CWE-89", "CWE-78", "CWE-22")
    ml_enabled = True

    def create_parser(self) -> Parser:
        """Create the Java Tree-sitter parser on demand."""
        return Parser(Language(tree_sitter_java.language()))

    def index_file(self, view: ProjectIndex, source_file: SourceFile) -> None:
        """Index one Java file."""
        indexer.index_file(view, source_file)

    def create_taint_semantics(self, view: ProjectIndex) -> JavaTaintSemantics:
        """Select Java source, sink, and call semantics."""
        return JavaTaintSemantics(view)


def create_plugin() -> JavaPlugin:
    """Create the built-in Java plugin for discovery."""
    return JavaPlugin()
