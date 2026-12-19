"""Benchmark all 10 new PHP models + benchmark_v1 on the 3 vulnerable WordPress plugins."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from module_static.languages.php.plugin import PhpPlugin
from module_static.ml.predictor import load_model, predict_project
from module_static.registry import LanguageRegistry
from module_static.scanner import discover

PLUGINS: dict[str, dict[str, Any]] = {
    "collapsing-categories": {
        "path": Path("test_wordpress/stage3_evaluation/real_cves/collapsing-categories"),
        "gt_cwe89": [("collapscatlist.php", "get_collapscat_fromdb"), ("collapscatlist.php", "list_categories")],
        "gt_cwe79": [],
    },
    "woo-product-filter": {
        "path": Path("test_wordpress/stage3_evaluation/real_cves/woo-product-filter"),
        "gt_cwe89": [
            ("classes/class-woobewoo-pf-controller.php", "woobewoo_pf_get_list_for_table"),
            ("classes/class-woobewoo-pf-table.php", "_getQueryString"),
            ("modules/woofilters/class-woobewoo-pf-woofilters.php", "getExistsMore"),
        ],
        "gt_cwe79": [
            ("modules/woofilters/class-woobewoo-pf-woofilters-controller.php", "woobewoo_pf_filters_frontend"),
            ("modules/woofilters/class-woobewoo-pf-woofilters.php", "render"),
        ],
    },
    "vikappointments": {
        "path": Path("test_wordpress/stage3_evaluation/real_cves/vikappointments"),
        "gt_cwe89": [
            ("site/helpers/libraries/import/classes/locations.php", "buildExportQuery"),
            ("site/helpers/libraries/import/object.php", "buildExportQuery"),
            ("admin/controllers/export.php", "download"),
        ],
        "gt_cwe79": [],
    },
}

MODELS = ["benchmark_v1"] + [f"php_exp_{i:02d}" for i in range(1, 11)]


def _match_gt(ml_anchors: set[tuple[str, str]], targets: list[tuple[str, str]]) -> list[str]:
    hits = []
    for fpath, sym_hint in targets:
        for mf, msym in ml_anchors:
            if mf.replace("\\", "/") == fpath and sym_hint.lower() in msym.lower():
                hits.append(f"{Path(fpath).name}:{sym_hint}")
                break
    return hits


def main() -> None:
    models_root = Path("models")
    registry = LanguageRegistry.discover()
    plugin = PhpPlugin()

    # Load all 11 bundles once.
    bundles = {ver: load_model(models_root, "php", ver) for ver in MODELS}

    wp_results: dict[str, dict[str, Any]] = {ver: {} for ver in MODELS}

    for pname, cfg in PLUGINS.items():
        t0 = time.perf_counter()
        inv = discover(cfg["path"], registry=registry, timeout_seconds=120.0)
        files = inv.files.get("php", [])
        view = plugin.build_index(inv.root, files, deadline=time.monotonic() + 180.0)
        static = plugin.analyze(view, deadline=time.monotonic() + 180.0)

        total_funcs = len(
            {
                (fn.file.relative_path, fn.symbol)
                for grp in view.functions.values()
                for fn in grp
            }
        )
        static_cwe89_spans = [
            (f.anchor["file_path"], f.anchor["start_line"], f.anchor.get("symbol") or "")
            for f in static.findings
            if any(h.get("cwe") == "CWE-89" for h in f.cwe_hypotheses)
        ]
        static_cwe79_spans = [
            (f.anchor["file_path"], f.anchor["start_line"], f.anchor.get("symbol") or "")
            for f in static.findings
            if any(h.get("cwe") == "CWE-79" for h in f.cwe_hypotheses)
        ]
        print(
            f"\n=== {pname} ({len(files)} files, {total_funcs} funcs, "
            f"static CWE-89={len(static_cwe89_spans)}, CWE-79={len(static_cwe79_spans)}, "
            f"prep={time.perf_counter()-t0:.1f}s) ==="
        )

        for ver in MODELS:
            t1 = time.perf_counter()
            ml_res = predict_project(view, bundles[ver])
            dt = round(time.perf_counter() - t1, 2)
            ml_count = len(ml_res.findings)
            alert_rate = round(100.0 * ml_count / total_funcs, 1) if total_funcs else 0.0
            ml_anchors = {
                (f.anchor["file_path"].replace("\\", "/"), str(f.anchor.get("symbol") or ""))
                for f in ml_res.findings
            }
            ml_spans = [
                (
                    f.anchor["file_path"].replace("\\", "/"),
                    int(f.anchor["start_line"]),
                    int(f.anchor["end_line"]),
                )
                for f in ml_res.findings
            ]

            def _overlap_count(static_spans: list[tuple[str, int, str]]) -> int:
                cnt = 0
                for sf, sline, _ in static_spans:
                    sfn = sf.replace("\\", "/")
                    if any(mf == sfn and ms <= sline <= me for mf, ms, me in ml_spans):
                        cnt += 1
                return cnt

            hyb89 = _overlap_count(static_cwe89_spans)
            hyb79 = _overlap_count(static_cwe79_spans)
            gt89_hits = _match_gt(ml_anchors, cfg["gt_cwe89"])
            gt79_hits = _match_gt(ml_anchors, cfg["gt_cwe79"])

            wp_results[ver][pname] = {
                "total_funcs": total_funcs,
                "ml_candidates": ml_count,
                "alert_rate_pct": alert_rate,
                "hybrid_cwe89": f"{hyb89}/{len(static_cwe89_spans)}",
                "hybrid_cwe79": f"{hyb79}/{len(static_cwe79_spans)}",
                "gt_cwe89_hits": gt89_hits,
                "gt_cwe79_hits": gt79_hits,
                "infer_sec": dt,
            }
            print(
                f"  {ver:12s}: ml={ml_count:4d}/{total_funcs:<4d} ({alert_rate:5.1f}%) | "
                f"hyb89={hyb89:2d}/{len(static_cwe89_spans):<2d} hyb79={hyb79}/{len(static_cwe79_spans)} | "
                f"gt89={len(gt89_hits)}/{len(cfg['gt_cwe89'])} gt79={len(gt79_hits)}/{len(cfg['gt_cwe79'])} ({dt}s)"
            )

    out_path = Path("reports/module1_ml/php_10_models_wp_eval.json")
    out_path.write_text(json.dumps(wp_results, indent=2), encoding="utf-8")
    print(f"\nSaved WordPress eval to {out_path}")


if __name__ == "__main__":
    main()
