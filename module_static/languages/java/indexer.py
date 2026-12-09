"""Java package, import, field, and callable indexing semantics."""

from __future__ import annotations

from module_static.languages.index import (
    FunctionDef,
    ProjectIndex,
    SourceFile,
    _enclosing_class,
    add_function,
    descendants,
    node_text,
)


def index_file(view: ProjectIndex, source_file: SourceFile) -> None:
    """Populate Java symbols and import metadata from one parsed source file."""
    source = source_file.source
    for declaration in source_file.tree.root_node.named_children:
        if declaration.type == "package_declaration" and declaration.named_children:
            source_file.package = node_text(declaration.named_children[0], source)
        if declaration.type == "import_declaration" and declaration.named_children:
            imported = node_text(declaration.named_children[0], source)
            source_file.imports[imported.rsplit(".", 1)[-1]] = imported
    for node in descendants(source_file.tree.root_node):
        if node.type in {"class_declaration", "record_declaration", "interface_declaration"}:
            name_node = node.child_by_field_name("name")
            if name_node:
                name = node_text(name_node, source)
                symbol = f"{source_file.package}.{name}" if source_file.package else name
                view.classes.add(symbol)
                body = node.child_by_field_name("body")
                if body:
                    for declaration in body.named_children:
                        if declaration.type != "field_declaration":
                            continue
                        for item in descendants(declaration):
                            if item.type == "variable_declarator":
                                field_name = item.child_by_field_name("name")
                                if field_name:
                                    view.fields.setdefault(symbol, []).append(
                                        node_text(field_name, source)
                                    )
        if node.type not in {"method_declaration", "constructor_declaration"}:
            continue
        name_node = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if not name_node or not body:
            continue
        name = node_text(name_node, source)
        owner = _enclosing_class(node, source)
        local_symbol = f"{owner}.{name}" if owner else name
        symbol = f"{source_file.package}.{local_symbol}" if source_file.package else local_symbol
        parameters = node.child_by_field_name("parameters")
        names = []
        if parameters:
            for child in parameters.named_children:
                parameter_name = child.child_by_field_name("name")
                if parameter_name:
                    names.append(node_text(parameter_name, source))
        add_function(
            view,
            FunctionDef(name, symbol, names, body, source_file, owner),
            local_symbol,
        )
