"""Independent Module 1 command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from jsonschema import ValidationError as SchemaValidationError

from module_static.core.exporter import write_envelope
from module_static.orchestrator import scan_project
from module_static.registry import LanguageRegistry


def main(argv: Sequence[str] | None = None) -> int:
    """Run the Module 1 static/ML scan or display language/capability metadata."""
    parser = argparse.ArgumentParser(description="Project-wide hybrid static vulnerability scanner")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("capabilities", help="Display tested language/CWE coverage")
    languages = commands.add_parser("languages", help="List registered language plugins")
    languages.add_argument("action", choices=("list",))
    scan = commands.add_parser("scan", help="Scan a source project")
    scan.add_argument("--project", type=Path, required=True)
    scan.add_argument("--output", type=Path, default=Path("outputs/candidates.json"))
    scan.add_argument("--sast-only", action="store_true")
    scan.add_argument("--models-root", type=Path, default=Path("models"))
    scan.add_argument("--java-model", default=None)
    scan.add_argument("--php-model", default=None)
    scan.add_argument("--model", action="append", default=[], metavar="LANGUAGE=VERSION")
    scan.add_argument("--ignore", action="append", default=[])
    scan.add_argument("--max-files", type=int, default=10_000)
    scan.add_argument("--max-bytes", type=int, default=2_000_000)
    scan.add_argument("--max-total-bytes", type=int, default=50_000_000)
    scan.add_argument("--timeout", type=float, default=30.0)
    scan.add_argument(
        "--max-ml-candidates",
        type=int,
        default=100,
        help="Cap ML-only candidates per language to top-K by score (0 = unlimited)",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    registry = LanguageRegistry.discover()
    for error in registry.errors:
        print(f"Plugin warning: {error}", file=sys.stderr)
    if args.command == "languages":
        for language in registry.list_languages():
            extensions = ", ".join(registry.get(language).extensions)
            print(f"{language:16} {extensions}")
        return 0
    if args.command == "capabilities":
        from dataclasses import asdict

        print(
            json.dumps(
                [
                    asdict(item)
                    for language in registry.list_languages()
                    for item in registry.get(language).capabilities()
                ],
                indent=2,
            )
        )
        return 0
    if min(args.max_files, args.max_bytes, args.max_total_bytes, args.timeout) <= 0:
        parser.error("Resource limits must be positive")
    versions = {
        lang: getattr(plugin, "default_model_version", "v1")
        for lang, plugin in registry.plugins.items()
    }
    if args.java_model is not None:
        versions["java"] = args.java_model
    if args.php_model is not None:
        versions["php"] = args.php_model
    for setting in args.model:
        language, separator, version = setting.partition("=")
        if not separator or language not in registry.plugins or not version.isidentifier():
            parser.error(
                f"Invalid --model value: {setting!r}; expected registered LANGUAGE=VERSION"
            )
        versions[language] = version
    try:
        envelope = scan_project(
            args.project,
            models_root=args.models_root,
            model_versions=versions,
            sast_only=args.sast_only,
            ignored=tuple(args.ignore),
            max_files=args.max_files,
            max_bytes=args.max_bytes,
            max_total_bytes=args.max_total_bytes,
            timeout_seconds=args.timeout,
            max_ml_candidates=max(0, args.max_ml_candidates),
        )
        write_envelope(envelope, args.output)
    except (OSError, ValueError, SchemaValidationError) as error:
        print(f"Scan failed: {error}", file=sys.stderr)
        return 2
    print(f"Wrote {len(envelope['candidates'])} candidates to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
