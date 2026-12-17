"""Coordinate bounded project scan, language plugins, and optional inference."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from module_static.core.contracts import Diagnostic
from module_static.core.exporter import make_envelope
from module_static.languages.plugin import SourcePlugin
from module_static.ml.predictor import load_model, predict_project, unavailable_diagnostic
from module_static.registry import LanguageRegistry
from module_static.scanner import discover


def scan_project(
    project: Path,
    *,
    models_root: Path = Path("models"),
    model_versions: dict[str, str] | None = None,
    sast_only: bool = False,
    ignored: tuple[str, ...] = (),
    max_files: int = 10_000,
    max_bytes: int = 2_000_000,
    max_total_bytes: int = 50_000_000,
    timeout_seconds: float = 30.0,
    max_ml_candidates: int = 100,
) -> dict[str, Any]:
    """Produce one Candidate V2 envelope for registered source languages."""
    registry = LanguageRegistry.discover()
    discovery_timeout = timeout_seconds
    inventory = discover(
        project,
        registry=registry,
        ignored=ignored,
        max_files=max_files,
        max_bytes=max_bytes,
        max_total_bytes=max_total_bytes,
        timeout_seconds=discovery_timeout,
    )
    total_discovered = sum(len(group) for group in inventory.files.values())
    # Scale phase budgets for large multi-hundred-file projects unless caller set a strict small timeout.
    if timeout_seconds >= 10.0 and total_discovered > 200:
        effective_timeout = max(timeout_seconds, min(300.0, 30.0 + 0.08 * total_discovered))
    else:
        effective_timeout = timeout_seconds
    # Reserve separate phase budgets so parsing/indexing cannot starve analysis or ML.
    index_budget = effective_timeout * 0.45
    analysis_budget = effective_timeout * 0.40
    ml_budget = effective_timeout * 0.15
    overall_deadline = time.monotonic() + effective_timeout
    findings = []
    diagnostics: list[Diagnostic] = inventory.diagnostics[:]
    diagnostics.extend(Diagnostic("plugin", error, "error") for error in registry.errors)
    capabilities = []
    versions = model_versions or {}
    semantic_coverage: dict[str, dict[str, int]] = {}
    ml_status: dict[str, str] = {}
    for language in registry.list_languages():
        plugin = registry.get(language)
        try:
            declared_capabilities = plugin.capabilities()
            make_envelope(inventory.root.name, [], [], declared_capabilities)
        except Exception as error:
            diagnostics.append(
                Diagnostic(
                    "plugin",
                    f"{language}: capabilities failed ({type(error).__name__}: {error})",
                    "error",
                    language,
                )
            )
            ml_status[language] = "analysis_failed"
            continue
        capabilities.extend(declared_capabilities)
        files = inventory.files.get(language, [])
        if not files:
            ml_status[language] = "not_applicable"
            continue
        if time.monotonic() > overall_deadline:
            diagnostics.append(
                Diagnostic(
                    "analysis",
                    "Project scan timeout",
                    "warning",
                    language,
                    impact="Analysis omitted",
                )
            )
            ml_status[language] = "timeout"
            continue
        try:
            if isinstance(plugin, SourcePlugin):
                index_deadline = min(overall_deadline, time.monotonic() + index_budget)
                view = plugin.build_index(inventory.root, files, deadline=index_deadline)
                analysis_deadline = min(overall_deadline, time.monotonic() + analysis_budget)
                static = plugin.analyze(view, deadline=analysis_deadline)
            else:
                view = plugin.build_index(inventory.root, files)
                static = plugin.analyze(view)
            view_diagnostics = getattr(view, "diagnostics", [])
            malformed = {item.file_path for item in view_diagnostics if item.stage == "parse"}
            for finding in static.findings:
                if finding.language != language:
                    raise ValueError(f"Finding language differs from plugin: {finding.language}")
                evidence_files = {item.get("file_path") for item in finding.evidence}
                if finding.anchor["file_path"] in malformed or evidence_files & malformed:
                    finding.analysis_status = "incomplete"
                    finding.unresolved.append(
                        {"reason": "Syntax errors in evidence-bearing source"}
                    )
                    for path in finding.paths:
                        path["complete"] = False
            make_envelope(
                inventory.root.name,
                static.findings,
                [*view_diagnostics, *static.diagnostics],
                [],
            )
            symbols = {
                (item.file.relative_path, item.symbol)
                for group in getattr(view, "functions", {}).values()
                for item in group
            }
            semantic_coverage[language] = {
                "parsed_files": len(getattr(view, "files", [])),
                "indexed_functions": len(symbols),
                "unresolved_diagnostics": sum(
                    "unresolved" in item.reason.lower() or "ambiguous" in item.reason.lower()
                    for item in [*view_diagnostics, *static.diagnostics]
                ),
            }
        except Exception as error:
            diagnostics.append(
                Diagnostic(
                    "plugin",
                    f"{language}: analysis failed ({type(error).__name__}: {error})",
                    "error",
                    language,
                )
            )
            ml_status[language] = "analysis_failed"
            continue
        diagnostics.extend(view_diagnostics)
        findings.extend(static.findings)
        diagnostics.extend(static.diagnostics)
        if sast_only or not getattr(plugin, "ml_enabled", False):
            ml_status[language] = "disabled"
            continue
        if time.monotonic() > overall_deadline:
            diagnostics.append(
                Diagnostic(
                    "ml",
                    "Project scan timeout",
                    "warning",
                    language,
                    impact="SAST-only scan",
                )
            )
            ml_status[language] = "timeout"
            continue
        _ = ml_budget
        try:
            model_version = versions.get(
                language, getattr(plugin, "default_model_version", "v1")
            )
            custom_predict = getattr(plugin, "predict_ml", None)
            if callable(custom_predict):
                ml_result = custom_predict(view, models_root, model_version)
            else:
                bundle = load_model(models_root, language, model_version)
                ml_result = predict_project(view, bundle, plugin=plugin)
            if any(finding.language != language for finding in ml_result.findings):
                raise ValueError("ML finding language differs from plugin")
            make_envelope(inventory.root.name, ml_result.findings, ml_result.diagnostics, [])
        except Exception as error:
            status = (
                "missing_model"
                if isinstance(error, FileNotFoundError)
                else "incompatible_model"
                if isinstance(error, ValueError)
                else "unavailable"
            )
            diagnostics.append(
                unavailable_diagnostic(language, f"ML {status} ({type(error).__name__})")
            )
            ml_status[language] = status
        else:
            ml_status[language] = "available"
            ml_findings = list(ml_result.findings)
            if max_ml_candidates > 0 and len(ml_findings) > max_ml_candidates:
                total_ml = len(ml_findings)
                ml_findings.sort(
                    key=lambda item: (
                        -(float(item.signals[0].get("score") or 0.0) if item.signals else 0.0),
                        str(item.anchor.get("file_path") or ""),
                        int(item.anchor.get("start_line") or 0),
                    )
                )
                ml_findings = ml_findings[:max_ml_candidates]
                diagnostics.append(
                    Diagnostic(
                        "ml",
                        f"Capped ML findings to top {max_ml_candidates} of {total_ml}",
                        "info",
                        language,
                    )
                )
            findings.extend(ml_findings)
            diagnostics.extend(ml_result.diagnostics)
    for finding in findings:
        if finding.language not in registry.plugins:
            raise ValueError(f"Finding declares unregistered language: {finding.language}")
    envelope = make_envelope(inventory.root.name, findings, diagnostics, capabilities)
    detection_coverage: dict[str, int] = {}
    for finding in findings:
        for hypothesis in finding.cwe_hypotheses:
            key = f"{finding.language}:{hypothesis['cwe']}"
            detection_coverage[key] = detection_coverage.get(key, 0) + 1
    envelope["scan"]["coverage"] = {
        "discovery": inventory.coverage(),
        "semantic": semantic_coverage,
        "detection": detection_coverage,
        "evaluation": "not_evaluated",
    }
    envelope["scan"]["ml_status"] = ml_status
    return envelope
