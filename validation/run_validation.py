"""
validation/run_validation.py — Phase 3 validation runner
===========================================================

Runs every case in `validation/dataset.py` through the REAL
`ThreatScorer.score()` + `TrustManager.apply()` code path (the same code
path `pipeline.py` uses in production) and computes standard classification
metrics from the actual results.

Usage
-----
    python -m validation.run_validation
    python -m validation.run_validation --json validation/results/latest.json

No numbers in this script are hand-typed into a report — every metric in
PHASE3_BENCHMARK_REPORT.md was produced by running this script and copying
its output verbatim.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
from typing import Any, Dict, List

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
sys.path.insert(0, _ROOT)

from threat_scorer import build_default_scorer          # noqa: E402
from trust_manager import TrustManager                   # noqa: E402
from validation.dataset import ALL_CASES, ValidationCase  # noqa: E402


def _predicted_label(classification: str) -> str:
    """Map the engine's 3-way classification down to the 2-way ground-truth
    label space used by this dataset. SUSPICIOUS is treated as "not clean"
    for FPR/FNR purposes (a SOC would still route it for review — the goal
    is to distinguish "cleared as safe" from "flagged"), and reported
    separately in the classification distribution for transparency."""
    if classification == "MALICIOUS":
        return "malicious"
    if classification == "SUSPICIOUS":
        return "malicious"   # flagged for review == not cleared
    return "clean"


def run(cases: List[ValidationCase] = ALL_CASES) -> Dict[str, Any]:
    scorer = build_default_scorer()
    trust  = TrustManager()

    rows: List[Dict[str, Any]] = []

    for case in cases:
        raw = scorer.score(
            case.file_info, case.pe_analysis, case.iocs,
            imports_count=case.imports_count,
        )
        adjusted = trust.apply(
            raw_score_result = raw,
            file_info         = case.file_info,
            hashes            = case.file_info.get("hashes", {}),
            pe_analysis       = case.pe_analysis,
            domain_analysis   = [],
            domains_detailed  = case.iocs.get("domains_detailed", []),
            apis              = case.iocs.get("apis", []),
        )

        predicted = _predicted_label(adjusted["classification"])
        correct   = predicted == case.label

        rows.append({
            "case_id":            case.case_id,
            "category":           case.category,
            "true_label":         case.label,
            "raw_score":          raw.get("score"),
            "raw_classification": raw.get("classification"),
            "final_score":        adjusted.get("score"),
            "final_classification": adjusted.get("classification"),
            "predicted_label":    predicted,
            "correct":            correct,
            "confidence":         raw.get("confidence"),
            "trust_tier":         adjusted.get("trust_decision", {}).get("tier"),
            "flags":              adjusted.get("flags", []),
        })

    return _compute_metrics(rows)


def _compute_metrics(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    n = len(rows)
    tp = sum(1 for r in rows if r["true_label"] == "malicious" and r["predicted_label"] == "malicious")
    tn = sum(1 for r in rows if r["true_label"] == "clean" and r["predicted_label"] == "clean")
    fp = [r for r in rows if r["true_label"] == "clean" and r["predicted_label"] == "malicious"]
    fn = [r for r in rows if r["true_label"] == "malicious" and r["predicted_label"] == "clean"]

    n_clean = sum(1 for r in rows if r["true_label"] == "clean")
    n_mal   = sum(1 for r in rows if r["true_label"] == "malicious")

    accuracy  = (tp + tn) / n if n else 0.0
    precision = tp / (tp + len(fp)) if (tp + len(fp)) else 0.0
    recall    = tp / (tp + len(fn)) if (tp + len(fn)) else 0.0
    f1        = (2 * precision * recall / (precision + recall)
                 if (precision + recall) else 0.0)
    fpr       = len(fp) / n_clean if n_clean else 0.0
    fnr       = len(fn) / n_mal if n_mal else 0.0
    specificity = tn / n_clean if n_clean else 0.0
    detection_rate = tp / n_mal if n_mal else 0.0

    dist: Dict[str, int] = {}
    for r in rows:
        dist[r["final_classification"]] = dist.get(r["final_classification"], 0) + 1

    confidences = [r["confidence"] for r in rows if r["confidence"] is not None]

    return {
        "n_cases":          n,
        "n_clean":          n_clean,
        "n_malicious":      n_mal,
        "true_positives":   tp,
        "true_negatives":   tn,
        "false_positives":  len(fp),
        "false_negatives":  len(fn),
        "accuracy":         round(accuracy, 4),
        "precision":        round(precision, 4),
        "recall":           round(recall, 4),
        "f1_score":         round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "specificity":       round(specificity, 4),
        "detection_rate":   round(detection_rate, 4),
        "confusion_matrix": {
            "true_positive":  tp,
            "true_negative":  tn,
            "false_positive": len(fp),
            "false_negative": len(fn),
        },
        "classification_distribution": dist,
        "average_confidence": (round(statistics.mean(confidences), 4)
                                if confidences else None),
        "confidence_stddev":  (round(statistics.pstdev(confidences), 4)
                                if len(confidences) > 1 else None),
        "false_positive_cases": fp,
        "false_negative_cases": fn,
        "all_rows":            rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", default=None,
                         help="Path to write full JSON results to")
    args = parser.parse_args()

    results = run()

    summary_keys = [
        "n_cases", "n_clean", "n_malicious",
        "true_positives", "true_negatives",
        "false_positives", "false_negatives",
        "accuracy", "precision", "recall", "f1_score",
        "false_positive_rate", "false_negative_rate", "specificity",
        "detection_rate", "confusion_matrix",
        "classification_distribution",
        "average_confidence", "confidence_stddev",
    ]
    print("=" * 70)
    print("PHASE 3 VALIDATION — SUMMARY (real execution, not invented)")
    print("=" * 70)
    for k in summary_keys:
        print(f"{k:32s} {results[k]}")

    if results["false_positive_cases"]:
        print("\nFALSE POSITIVES:")
        for r in results["false_positive_cases"]:
            print(f"  - {r['case_id']:40s} score={r['final_score']:>3} "
                  f"class={r['final_classification']:20s} tier={r['trust_tier']}")

    if results["false_negative_cases"]:
        print("\nFALSE NEGATIVES:")
        for r in results["false_negative_cases"]:
            print(f"  - {r['case_id']:40s} score={r['final_score']:>3} "
                  f"class={r['final_classification']:20s} tier={r['trust_tier']}")

    if args.json:
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w") as fh:
            json.dump(results, fh, indent=2, default=str)
        print(f"\nFull results written to {args.json}")


if __name__ == "__main__":
    main()
