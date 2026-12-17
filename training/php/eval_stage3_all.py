"""Evaluate Module 1 (upgraded SAST + php_exp_08 vs php_v3_et vs php_v3_lr) across ALL targets in test_wordpress/stage3_evaluation."""

from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from module_static.languages.php.plugin import PhpPlugin
from module_static.ml.predictor import load_model, predict_project
from module_static.registry import LanguageRegistry
from module_static.scanner import discover

STAGE3_ROOT = Path("test_wordpress/stage3_evaluation")
MODELS = ("php_exp_08", "php_v3_et", "php_v3_lr")

# Known ground-truth vulnerable methods for real_cves plugins (from eval_10_models_on_wp.py + manual audit)
REAL_CVE_GT: dict[str, list[tuple[str, str]]] = {
    "collapsing-categories": [
        ("collapscatlist.php", "get_collapscat_fromdb"),
        ("collapscatlist.php", "list_categories"),
    ],
    "woo-product-filter": [
        ("classes/class-woobewoo-pf-controller.php", "woobewoo_pf_get_list_for_table"),
        ("classes/class-woobewoo-pf-table.php", "_getQueryString"),
        ("modules/woofilters/class-woobewoo-pf-woofilters.php", "getExistsMore"),
        ("modules/woofilters/class-woobewoo-pf-woofilters-controller.php", "woobewoo_pf_filters_frontend"),
        ("modules/woofilters/class-woobewoo-pf-woofilters.php", "render"),
    ],
    "vikappointments": [
        ("site/helpers/libraries/import/classes/locations.php", "buildExportQuery"),
        ("site/helpers/libraries/import/object.php", "buildExportQuery"),
        ("admin/controllers/export.php", "download"),
    ],
    "codecolorer": [
        ("codecolorer-core.php", "performHighlightCodeBlock"),
        ("codecolorer-core.php", "beforeProtectComment"),
        ("codecolorer-core.php", "performHighlightGeshi"),
    ],
    "cryptx": [
        ("classes/CryptX.php", "cryptXtinyUrl"),
        ("classes/CryptX.php", "addAttributesToAnchor"),
        ("classes/CryptX.php", "addClassToAnchor"),
        ("classes/CryptX.php", "addIdToAnchor"),
        ("classes/CryptX.php", "convertArrayToArgumentString"),
    ],
}


def collect_targets() -> list[tuple[str, str, Path]]:
    """Collect (category, name, path) for every target under test_wordpress/stage3_evaluation."""
    targets: list[tuple[str, str, Path]] = []
    for entry in sorted(STAGE3_ROOT.iterdir()):
        if not entry.is_dir():
            continue
        if entry.name in {"real_cves", "real_plugins"}:
            for sub in sorted(entry.iterdir()):
                if sub.is_dir():
                    targets.append((entry.name, sub.name, sub))
        else:
            targets.append(("wp_sard_cves", entry.name, entry))
    return targets


def _match_gt(anchors: list[tuple[str, str, float]], gt: list[tuple[str, str]]) -> list[dict[str, Any]]:
    hits = []
    for fpath, sym_hint in gt:
        for rank, (af, asym, score) in enumerate(anchors, start=1):
            if af.replace("\\", "/") == fpath and sym_hint.lower() in asym.lower():
                hits.append({"target": f"{Path(fpath).name}:{sym_hint}", "rank": rank, "score": round(score, 4)})
                break
    return hits


def main() -> None:
    """Run SAST + all 3 ML models across every target in stage3_evaluation."""
    models_root = Path("models")
    registry = LanguageRegistry.discover()
    plugin = PhpPlugin()
    bundles = {ver: load_model(models_root, "php", ver) for ver in MODELS}
    targets = collect_targets()
    print(f"Found {len(targets)} targets in {STAGE3_ROOT}")

    report: dict[str, Any] = {"models": list(MODELS), "targets": []}

    for category, name, path in targets:
        t0 = time.perf_counter()
        inv = discover(path, registry=registry, timeout_seconds=120.0)
        files = inv.files.get("php", [])
        view = plugin.build_index(inv.root, files, deadline=time.monotonic() + 180.0)
        static = plugin.analyze(view, deadline=time.monotonic() + 180.0)
        total_funcs = len(
            {(fn.file.relative_path, fn.symbol) for grp in view.functions.values() for fn in grp}
        )
        static_cwes = Counter(
            h["cwe"] for f in static.findings for h in f.cwe_hypotheses
        )
        entry: dict[str, Any] = {
            "category": category,
            "name": name,
            "php_files": len(files),
            "total_functions": total_funcs,
            "static_findings": len(static.findings),
            "static_cwes": dict(sorted(static_cwes.items())),
            "ml": {},
        }

        gt_list = REAL_CVE_GT.get(name, [])
        for ver in MODELS:
            ml_res = predict_project(view, bundles[ver])
            anchors = [
                (
                    f.anchor["file_path"],
                    str(f.anchor.get("symbol") or ""),
                    float(f.signals[0]["score"]),
                )
                for f in ml_res.findings
            ]
            rate = round(len(anchors) / total_funcs, 4) if total_funcs else 0.0
            gt_hits = _match_gt(anchors, gt_list) if gt_list else []
            top3 = [
                {"file": a[0], "symbol": a[1], "score": round(a[2], 4)}
                for a in anchors[:3]
            ]
            entry["ml"][ver] = {
                "flagged": len(anchors),
                "flag_rate": rate,
                "gt_hits": gt_hits,
                "gt_total": len(gt_list),
                "top3": top3,
            }

        elapsed = round(time.perf_counter() - t0, 1)
        print(
            f"[{category}] {name:38s} | files={len(files):4d} funcs={total_funcs:5d} "
            f"| SAST={len(static.findings):3d} "
            f"| exp08={entry['ml']['php_exp_08']['flagged']:4d} ({entry['ml']['php_exp_08']['flag_rate']*100:4.1f}%) "
            f"| v3_et={entry['ml']['php_v3_et']['flagged']:4d} ({entry['ml']['php_v3_et']['flag_rate']*100:4.1f}%) "
            f"| v3_lr={entry['ml']['php_v3_lr']['flagged']:4d} ({entry['ml']['php_v3_lr']['flag_rate']*100:4.1f}%) "
            f"| {elapsed}s"
        )
        report["targets"].append(entry)

    out_path = Path("reports/module1_ml/stage3_all_evaluation.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved full stage3 evaluation to {out_path}")


if __name__ == "__main__":
    main()
