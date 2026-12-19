# Third-language extensibility review

This is a code review, not an experimental proof of JavaScript support. No third-language implementation was made.

| Area | Status | JavaScript path |
|---|---|---|
| `module_static/languages/plugin.py` `SourcePlugin` | Reusable with implementation | Add a JavaScript plugin with its language identity, indexing and analysis behavior. |
| `module_static/registry.py` `PLUGINS` | Reusable with configuration | Register the new plugin; this file currently constructs Java and PHP explicitly. |
| `module_static/scanner.py` `EXTENSIONS` and `ScanInventory.files` | Architectural limitation | Add `.js` and related extensions and make the inventory language map extensible. |
| `module_static/languages/index.py` `_parser`, symbol extraction, imports/includes | Requires implementation | Add a Tree-sitter JavaScript grammar and JavaScript indexing/resolution semantics. The parser factory and symbol cases are hardcoded for Java/PHP. |
| `module_static/languages/taint.py` | Requires implementation | Add JavaScript-specific sources, sinks, sanitizers, call/async semantics, and tests. Its current language branches cannot establish JavaScript behavior. |
| `module_static/ml/features/ast_ngrams.py` | Reusable with configuration | The n-gram algorithm is language neutral, but accepted languages and grammar selection are explicit. Train a separate JavaScript model with a versioned schema. |
| `module_static/ml/predictor.py` | Reusable with configuration | `load_model` restricts language names; `predict_project` assumes named functions in the project index. Support for top-level and callback code would need a defined anchor policy. |
| `module_static/orchestrator.py` | Mostly reusable | It iterates registered plugins, but `scanner` must discover the new language and `main.py` currently offers only Java/PHP model version flags. |
| `module_static/core/contracts.py`, `fusion.py`, `exporter.py` | Reusable | Their core data flow is mostly language-neutral. Validate actual JavaScript findings before claiming support. |
| `module_static/schemas/candidate.schema.json` | Architectural limitation | The schema explicitly enumerates `java`/`php` languages and `sink`/`method` granularity. A third language requires a schema update and consumer compatibility review. |

The existing project index supports bounded cross-file direct calls and literal PHP includes; it does not model JavaScript modules, dynamic imports, event callbacks, promises, prototype dispatch, or framework routes. A third language needs its own source/sink rules and separate test coverage before its static capabilities can be declared even partial. Binary AST n-gram training can reuse the benchmark experiment shape only after defensible JavaScript labels, grouping, and file-level versus function-level representation are chosen. The present Java/PHP models cannot be reused as JavaScript models.

Hypothetical implementation order: add a grammar dependency, build `module_static/languages/javascript/plugin.py`, extend discovery and registry, implement indexing and JavaScript taint semantics, add a language-specific training adapter and artifact directory, then add positive/negative SAST tests, missing-model fallback, ML parity, mixed-project scan, and Candidate V2 schema tests. No current test demonstrates this path.
