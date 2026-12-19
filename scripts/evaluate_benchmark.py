"""Evaluate SQLGuard static, ML, and hybrid routing against reproducible benchmarks."""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import brier_score_loss, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

from train_classifier import cross_validate_grouped


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", nargs="?", default="data/benchmark_features.jsonl")
    parser.add_argument("--band-low", type=float, default=0.30)
    parser.add_argument("--band-high", type=float, default=0.70)
    parser.add_argument("--llm-cost-per-1k", type=float, default=0.45, help="Estimated USD per 1,000 LLM calls")
    parser.add_argument("--out", default="artifacts/benchmark_summary.json")
    args = parser.parse_args()

    rows = [json.loads(line) for line in Path(args.dataset).read_text(encoding="utf-8").splitlines() if line.strip()]
    groups = [row["database_id"] for row in rows]
    feature_names = sorted(rows[0]["features"])
    X = pd.DataFrame([{key: float(row["features"].get(key, 0.0)) for key in feature_names} for row in rows])
    y = pd.Series([int(row["wrong"]) for row in rows])

    heuristic_scores = np.array([float(row.get("heuristic_score", 0.0)) for row in rows])
    heuristic_preds = (heuristic_scores >= 0.40).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, heuristic_preds, labels=[0, 1]).ravel()
    heuristic_metrics = {
        "method": "Static rules (>=0.40)",
        "precision": round(float(precision_score(y, heuristic_preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y, heuristic_preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y, heuristic_preds, zero_division=0)), 4),
        "fpr": round(float(fp / max(1, fp + tn)), 4),
        "fnr": round(float(fn / max(1, fn + tp)), 4),
        "roc_auc": round(float(roc_auc_score(y, heuristic_scores)), 4),
        "brier_score": round(float(brier_score_loss(y, heuristic_scores)), 4),
        "llm_calls_per_1k": 0.0,
        "est_usd_per_1k": 0.0,
    }

    report_rows = [heuristic_metrics]
    for model_type, label in [
        ("logreg", "Logistic Regression (calibrated)"),
        ("rf", "Random Forest (calibrated)"),
        ("xgboost", "XGBoost (calibrated)"),
    ]:
        t0 = time.perf_counter()
        res = cross_validate_grouped(X, y, groups, model_type, calibrate=True)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        probs = res["oof_probs"]
        in_band = (probs >= args.band_low) & (probs <= args.band_high)
        calls_per_1k = round(float(in_band.mean() * 1000), 1)
        report_rows.append({
            "method": label,
            "precision": res["precision"],
            "recall": res["recall"],
            "f1": res["f1"],
            "fpr": res["fpr"],
            "fnr": res["fnr"],
            "roc_auc": res["roc_auc"],
            "brier_score": res["brier_score"],
            "llm_calls_per_1k": calls_per_1k,
            "est_usd_per_1k": round(calls_per_1k / 1000.0 * args.llm_cost_per_1k, 4),
            "cv_elapsed_ms": elapsed_ms,
        })

    summary = {
        "dataset": args.dataset,
        "total_queries": len(rows),
        "wrong_queries": int(y.sum()),
        "correct_queries": int((1 - y).sum()),
        "distinct_databases": len(set(groups)),
        "uncertainty_band": [args.band_low, args.band_high],
        "llm_cost_assumption_usd_per_1k": args.llm_cost_per_1k,
        "llm_only_baseline": "not_executed_requires_live_api_key",
        "results": report_rows,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"Dataset: {len(rows)} queries across {len(set(groups))} databases ({int(y.sum())} wrong, {int((1-y).sum())} correct)")
    print(f"{'Method':34s} | {'Prec':>5s} | {'Rec':>5s} | {'F1':>5s} | {'FPR':>5s} | {'FNR':>5s} | {'AUC':>5s} | {'Brier':>5s} | {'LLM/1k':>6s}")
    print("-" * 100)
    for r in report_rows:
        print(
            f"{r['method']:34s} | {r['precision']:5.3f} | {r['recall']:5.3f} | "
            f"{r['f1']:5.3f} | {r['fpr']:5.3f} | {r['fnr']:5.3f} | "
            f"{r['roc_auc']:5.3f} | {r['brier_score']:5.3f} | {r['llm_calls_per_1k']:6.1f}"
        )


if __name__ == "__main__":
    main()
