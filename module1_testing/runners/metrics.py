"""Compute testcase-level confusion matrices with honest denominators."""

from __future__ import annotations

from collections import Counter
from math import sqrt
from typing import Any


def _ratio(numerator: int | float, denominator: int | float) -> float | None:
    """Return no metric when its denominator is zero."""
    return numerator / denominator if denominator else None


def calculate(rows: list[dict[str, Any]], key: str = "verdict") -> dict[str, Any]:
    """Calculate case-level metrics from eligible completed observations.

    Args:
        rows: Per-testcase evaluation rows.
        key: Verdict column, either SAST verdict or ML binary verdict.

    Returns:
        Counts and available measures; undefined measures are null.
    """
    counts = Counter(row.get(key) for row in rows)
    tp, fp, fn, tn = (counts[name] for name in ("tp", "fp", "fn", "tn"))
    evaluated = tp + fp + fn + tn
    both_classes = tp + fn > 0 and fp + tn > 0
    precision = _ratio(tp, tp + fp) if both_classes else None
    recall = _ratio(tp, tp + fn)
    fpr = _ratio(fp, fp + tn) if both_classes else None
    denominator = sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "evaluated": evaluated, "skipped": len(rows) - evaluated,
        "execution_failures": counts["execution_failure"],
        "incomplete": counts["incomplete"], "manual_review": counts["manual_review"],
        "precision": precision, "recall": recall,
        "f1": _ratio(2 * tp, 2 * tp + fp + fn) if both_classes else None,
        "f2": _ratio(5 * tp, 5 * tp + 4 * fn + fp) if both_classes else None,
        "false_positive_rate": fpr,
        "accuracy": _ratio(tp + tn, evaluated) if both_classes else None,
        "mcc": (tp * tn - fp * fn) / denominator if denominator else None,
    }
