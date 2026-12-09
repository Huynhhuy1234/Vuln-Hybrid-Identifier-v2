"""Java source, sink, sanitizer, and call-resolution strategy."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from tree_sitter import Node

from module_static.languages.index import FunctionDef, ProjectIndex, SourceFile
from module_static.languages.taint import Value

Location = Callable[[Node, SourceFile, str], dict[str, Any]]


class JavaTaintSemantics:
    """Interpret the Java APIs supported by the bounded taint engine."""

    def __init__(self, view: ProjectIndex) -> None:
        """Bind project symbols for direct-call resolution."""
        self.view = view

    def top_level_nodes(self, source_file: SourceFile) -> Iterable[Node]:
        """Java executable statements are indexed inside methods."""
        return ()

    def source_expression(
        self, node: Node, source_file: SourceFile, location: Location
    ) -> Value | None:
        """Java source APIs are represented as calls."""
        return None

    def source_call(
        self,
        name: str,
        receiver: str | None,
        node: Node,
        source_file: SourceFile,
        location: Location,
    ) -> Value | None:
        """Recognize servlet request reads as tainted sources."""
        if (
            name in {"getParameter", "getHeader"}
            and receiver
            and receiver.lower().split(".")[-1] in {"request", "req"}
        ):
            evidence = location(node, source_file, "source")
            return Value([evidence], [evidence])
        return None

    def sanitizer(self, name: str) -> str | None:
        """Recognize context-aware HTML encoding."""
        return {"encodeForHTML": "CWE-79"}.get(name)

    def is_passthrough(self, name: str) -> bool:
        """Report whether a helper transforms data while preserving taint."""
        return False

    def sink_cwe(self, name: str, receiver: str | None, node_type: str) -> str | None:
        """Map selected Java sink APIs to CWE families."""
        if name in {"print", "write"} and receiver and "response" in receiver.lower():
            return "CWE-79"
        if name in {"executeQuery", "executeUpdate", "execute"}:
            return "CWE-89"
        if name == "exec" and receiver and "Runtime" in receiver:
            return "CWE-78"
        if name in {"readString", "readAllBytes", "newInputStream"}:
            return "CWE-22"
        return None

    def resolve_call(
        self,
        name: str,
        receiver: str | None,
        source_file: SourceFile,
        caller_symbol: str,
        arity: int,
        call_type: str,
    ) -> list[FunctionDef]:
        """Resolve exact Java calls using imports, package, and class names."""
        if receiver:
            imported = source_file.imports.get(receiver)
            if imported:
                found = self.view.resolve(f"{imported}.{name}", arity)
                if found:
                    return found
            if source_file.package:
                found = self.view.resolve(f"{source_file.package}.{receiver}.{name}", arity)
                if found:
                    return found
            return self.view.resolve(f"{receiver}.{name}", arity)
        return self.view.resolve(name, arity)
