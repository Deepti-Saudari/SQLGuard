"""Experimental benchmark runner for the corrected dataset (`data/benchmark_pairs_corrected.jsonl`).

Experimental adaptations vs. `scripts/train_classifier.py` and `scripts/evaluate_benchmark.py`
(both original scripts remain untouched):
1. Reads `data/benchmark_pairs_corrected.jsonl` and generates `artifacts/corrected_benchmark/benchmark_features_corrected.jsonl`.
2. Evaluates BOTH `original_wrong` (91 wrong / 70 correct) and `corrected_wrong` (102 wrong / 59 correct)
   using identical `GroupKFold(n_splits=5)` by `database_id` and Platt sigmoid calibration.
3. Evaluates actual production heuristic behavior (`any finding / heuristic_flagged`) alongside
   `heuristic_score >= 0.40` and `>= 0.27`, plus full feature-subset ablations.
4. Measures artifact size, single-query inference latency, ECE, Log-Loss, Brier, confusion matrices,
   rule-vs-ML disagreements, and simulated `[0.30, 0.70]` LLM escalation metrics.
5. Writes all outputs solely to `artifacts/corrected_benchmark/` and `reports/corrected_benchmark/`.
"""
from __future__ import annotations

import csv
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str((ROOT / "scripts").resolve()))
from train_classifier import build_estimator, cross_validate_grouped  # noqa: E402
from sqlguard import analyze  # noqa: E402


RULE_FEATURES = {
    "finding_count", "high_finding_count", "medium_finding_count", "low_finding_count",
    "unaggregated_select_without_group_by", "missing_time_filter_flag",
    "missing_location_filter_flag", "missing_group_by_flag", "missing_limit_flag",
    "join_fanout_flag", "order_mismatch_flag", "aggregate_mismatch_flag",
    "schema_error_flag", "cartesian_join_flag",
}
STRUCTURAL_FEATURES = {
    "has_group_by", "has_join", "has_where", "has_aggregate", "table_count",
    "join_count", "where_predicate_count", "has_limit", "has_order_by",
    "has_having", "has_distinct", "has_subquery_or_cte", "uses_count_star",
    "uses_count_distinct", "select_star", "select_col_count", "ast_depth",
    "window_function_count",
}
EXEC_FEATURES = {
    "execution_error", "empty_result", "duplicate_preview_rows",
    "null_cells_in_preview", "preview_row_count", "preview_col_count",
    "preview_truncated", "preview_elapsed_ms", "preview_null_ratio",
    "preview_duplicate_ratio", "is_single_scalar_result",
}
NL_SCHEMA_FEATURES = {
    "asks_for_top_n", "asks_for_time", "asks_for_each_per", "asks_for_how_many",
    "asks_for_average", "asks_for_sum_total", "asks_for_distinct", "asks_for_ranking",
    "asks_for_threshold", "question_schema_table_mentions", "question_schema_table_coverage",
}


def compute_ece(y_true: np.ndarray, probs: np.ndarray, n_bins: int = 5) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    total = len(y_true)
    ece = 0.0
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        mask = (probs >= lo) & (probs <= hi if i == n_bins - 1 else probs < hi)
        if mask.any():
            ece += (mask.sum() / total) * abs(float(y_true[mask].mean()) - float(probs[mask].mean()))
    return round(float(ece), 4)


def compute_metrics(
    *,
    dataset_version: str,
    model_name: str,
    feature_set: str,
    feature_count: int,
    y_true: pd.Series,
    probs: np.ndarray,
    preds: np.ndarray | None = None,
    artifact_kb: float = 0.0,
    fit_ms: float = 0.0,
    single_inference_ms: float = 0.0,
) -> dict:
    y_arr = y_true.to_numpy()
    p_bin = (probs >= 0.5).astype(int) if preds is None else preds.astype(int)
    tn, fp, fn, tp = confusion_matrix(y_arr, p_bin, labels=[0, 1]).ravel()
    in_band = (probs >= 0.30) & (probs <= 0.70)
    out_band = ~in_band
    out_acc = float(accuracy_score(y_arr[out_band], p_bin[out_band])) if out_band.any() else 0.0
    in_band_wrong = int((in_band & (y_arr == 1)).sum())
    in_band_correct = int((in_band & (y_arr == 0)).sum())
    bypassed_wrong = int((~in_band & (probs < 0.30) & (y_arr == 1)).sum())
    calls_per_1k = round(float(in_band.mean() * 1000.0), 1)
    return {
        "dataset_version": dataset_version,
        "model": model_name,
        "feature_set": feature_set,
        "feature_count": feature_count,
        "accuracy": round(float(accuracy_score(y_arr, p_bin)), 4),
        "precision": round(float(precision_score(y_arr, p_bin, zero_division=0)), 4),
        "recall": round(float(recall_score(y_arr, p_bin, zero_division=0)), 4),
        "f1": round(float(f1_score(y_arr, p_bin, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_arr, probs)), 4),
        "brier_score": round(float(brier_score_loss(y_arr, probs)), 4),
        "log_loss": round(float(log_loss(y_arr, np.clip(probs, 1e-6, 1.0 - 1e-6))), 4),
        "ece_5bin": compute_ece(y_arr, probs, n_bins=5),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "fpr": round(float(fp / max(1, fp + tn)), 4),
        "fnr": round(float(fn / max(1, fn + tp)), 4),
        "artifact_kb": artifact_kb,
        "fit_ms": fit_ms,
        "single_inference_ms": single_inference_ms,
        "in_band_count": int(in_band.sum()),
        "in_band_rate": round(float(in_band.mean()), 4),
        "in_band_wrong": in_band_wrong,
        "in_band_correct": in_band_correct,
        "bypassed_wrong_lt_030": bypassed_wrong,
        "out_of_band_accuracy": round(out_acc, 4),
        "est_llm_calls_per_1k": calls_per_1k,
    }


def build_corrected_features(pairs_path: Path, out_features_path: Path) -> list[dict]:
    rows_out = []
    for line in pairs_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        report = analyze(rec["question"], rec["generated_sql"], ROOT / rec["database"])
        rows_out.append({
            "row_index": rec["row_index"],
            "database_id": rec["database_id"],
            "question": rec["question"],
            "generated_sql": rec["generated_sql"],
            "reference_sql": rec["reference_sql"],
            "category": rec["category"],
            "original_wrong": bool(rec["original_wrong"]),
            "corrected_wrong": bool(rec["corrected_wrong"]),
            "label_corrected": bool(rec["label_corrected"]),
            "features": report.features,
            "heuristic_score": report.risk_score,
            "heuristic_flagged": bool(report.findings),
            "finding_codes": [f.code for f in report.findings],
        })
    out_features_path.parent.mkdir(parents=True, exist_ok=True)
    out_features_path.write_text("".join(json.dumps(r) + "\n" for r in rows_out), encoding="utf-8")
    return rows_out


def measure_artifact_and_latency(
    X: pd.DataFrame,
    y: pd.Series,
    model_type: str,
    out_path: Path,
) -> tuple[float, float, float]:
    pos = int(y.sum())
    neg = int(len(y) - pos)
    t0 = time.perf_counter()
    est = build_estimator(model_type, scale_pos_weight=float(neg / max(1, pos)), calibrate=True)
    est.fit(X, y)
    fit_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": est, "features": list(X.columns), "model_type": f"{model_type}-calibrated"}, out_path)
    size_kb = round(out_path.stat().st_size / 1024.0, 2)
    single = X.iloc[[0]]
    est.predict_proba(single)  # warm-up
    t1 = time.perf_counter()
    for _ in range(100):
        est.predict_proba(single)
    single_ms = round((time.perf_counter() - t1) * 1000.0 / 100.0, 3)
    return size_kb, fit_ms, single_ms


def main() -> None:
    pairs_corr = ROOT / "data" / "benchmark_pairs_corrected.jsonl"
    art_dir = ROOT / "artifacts" / "corrected_benchmark"
    rep_dir = ROOT / "reports" / "corrected_benchmark"
    art_dir.mkdir(parents=True, exist_ok=True)
    rep_dir.mkdir(parents=True, exist_ok=True)

    feat_rows = build_corrected_features(pairs_corr, art_dir / "benchmark_features_corrected.jsonl")
    all_features = sorted(feat_rows[0]["features"])
    assert set(all_features) == (RULE_FEATURES | STRUCTURAL_FEATURES | EXEC_FEATURES | NL_SCHEMA_FEATURES)
    groups = [r["database_id"] for r in feat_rows]
    y_orig = pd.Series([int(r["original_wrong"]) for r in feat_rows])
    y_corr = pd.Series([int(r["corrected_wrong"]) for r in feat_rows])

    h_scores = np.array([float(r["heuristic_score"]) for r in feat_rows])
    h_flagged = np.array([1 if r["heuristic_flagged"] else 0 for r in feat_rows])

    model_rows: list[dict] = []
    ablation_rows: list[dict] = []
    oof_store: dict[str, np.ndarray] = {}

    # Measure static rule baselines on both label sets
    for ds_label, y_vec in [("original_161", y_orig), ("corrected_161", y_corr)]:
        model_rows.append(compute_metrics(
            dataset_version=ds_label,
            model_name="Static rules (actual any-finding / >=0.16)",
            feature_set="rule_engine",
            feature_count=14,
            y_true=y_vec,
            probs=h_scores,
            preds=h_flagged,
        ))
        model_rows.append(compute_metrics(
            dataset_version=ds_label,
            model_name="Static rules (medium+ / >=0.27)",
            feature_set="rule_engine",
            feature_count=14,
            y_true=y_vec,
            probs=h_scores,
            preds=(h_scores >= 0.27).astype(int),
        ))
        model_rows.append(compute_metrics(
            dataset_version=ds_label,
            model_name="Static rules (>=0.40 eval threshold)",
            feature_set="rule_engine",
            feature_count=14,
            y_true=y_vec,
            probs=h_scores,
            preds=(h_scores >= 0.40).astype(int),
        ))

    X_all = pd.DataFrame([{k: float(r["features"].get(k, 0.0)) for k in all_features} for r in feat_rows])

    # Evaluate LogReg, RF, XGBoost on Original vs Corrected (full 54 features)
    for ds_label, y_vec in [("original_161", y_orig), ("corrected_161", y_corr)]:
        for mtype in ("logreg", "rf", "xgboost"):
            res = cross_validate_grouped(X_all, y_vec, groups, mtype, calibrate=True)
            size_kb, fit_ms, single_ms = (0.0, 0.0, 0.0)
            if ds_label == "corrected_161":
                size_kb, fit_ms, single_ms = measure_artifact_and_latency(
                    X_all, y_vec, mtype, art_dir / f"{mtype}_corrected.joblib"
                )
                oof_store[mtype] = res["oof_probs"]
            row = compute_metrics(
                dataset_version=ds_label,
                model_name=f"{mtype}-calibrated",
                feature_set="All 54 features",
                feature_count=54,
                y_true=y_vec,
                probs=res["oof_probs"],
                artifact_kb=size_kb,
                fit_ms=fit_ms,
                single_inference_ms=single_ms,
            )
            model_rows.append(row)

    # Full Ablations on Corrected Benchmark
    ablation_configs = [
        ("All 54 features", sorted(all_features)),
        ("Without rule flags (40 features)", sorted(set(all_features) - RULE_FEATURES)),
        ("Structural + Execution only (29 features)", sorted(STRUCTURAL_FEATURES | EXEC_FEATURES)),
        ("Structural AST only (18 features)", sorted(STRUCTURAL_FEATURES)),
        ("Execution preview only (11 features)", sorted(EXEC_FEATURES)),
        ("NL + Schema alignment only (11 features)", sorted(NL_SCHEMA_FEATURES)),
        ("Rule flags only (14 features)", sorted(RULE_FEATURES)),
    ]

    # Add static baseline to ablation CSV for reference
    ablation_rows.append(compute_metrics(
        dataset_version="corrected_161",
        model_name="Static rules (any finding)",
        feature_set="Rule engine deterministic",
        feature_count=14,
        y_true=y_corr,
        probs=h_scores,
        preds=h_flagged,
    ))

    for fs_name, cols in ablation_configs:
        X_sub = pd.DataFrame([{k: float(r["features"].get(k, 0.0)) for k in cols} for r in feat_rows])
        for mtype in ("logreg", "rf", "xgboost"):
            res = cross_validate_grouped(X_sub, y_corr, groups, mtype, calibrate=True)
            row = compute_metrics(
                dataset_version="corrected_161",
                model_name=f"{mtype}-calibrated",
                feature_set=fs_name,
                feature_count=len(cols),
                y_true=y_corr,
                probs=res["oof_probs"],
            )
            ablation_rows.append(row)
            if fs_name == "Without rule flags (40 features)":
                oof_store[f"{mtype}_norule"] = res["oof_probs"]

    # Write CSV reports
    fieldnames = list(model_rows[0].keys())
    with (rep_dir / "model_comparison.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(model_rows)

    with (rep_dir / "ablation_results.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(ablation_rows)

    # Disagreement extraction on corrected benchmark (Rules vs LogReg/RF/XGBoost)
    disagreements = []
    for i, r in enumerate(feat_rows):
        actual = int(r["corrected_wrong"])
        rule_pred = int(r["heuristic_flagged"])
        entry = {
            "row_index": i,
            "database_id": r["database_id"],
            "category": r["category"],
            "question": r["question"],
            "generated_sql": r["generated_sql"],
            "actual_wrong": actual,
            "rule_pred": rule_pred,
            "heuristic_score": r["heuristic_score"],
            "finding_codes": r["finding_codes"],
        }
        for mtype in ("logreg", "rf", "xgboost"):
            p = float(oof_store[mtype][i])
            entry[f"{mtype}_prob"] = round(p, 3)
            entry[f"{mtype}_pred"] = int(p >= 0.5)
        disagreements.append(entry)

    # Check near-duplicate / repeated template counts
    unique_questions = len({r["question"] for r in feat_rows})
    unique_sqls = len({r["generated_sql"] for r in feat_rows})

    # Inspect feature importances on corrected XGBoost & RF + LogReg top coefs
    xgb_art = joblib.load(art_dir / "xgboost_corrected.joblib")
    xgb_imps = np.mean([cc.estimator.feature_importances_ for cc in xgb_art["model"].calibrated_classifiers_], axis=0)
    top_xgb = [(n, round(float(v), 4)) for n, v in sorted(zip(all_features, xgb_imps), key=lambda x: -x[1])[:12]]

    lr_art = joblib.load(art_dir / "logreg_corrected.joblib")
    lr_coefs = np.mean([np.abs(cc.estimator.named_steps["logisticregression"].coef_[0]) for cc in lr_art["model"].calibrated_classifiers_], axis=0)
    top_lr = [(n, round(float(v), 4)) for n, v in sorted(zip(all_features, lr_coefs), key=lambda x: -x[1])[:12]]

    summary = {
        "dataset_stats": {
            "total": len(feat_rows),
            "distinct_databases": len(set(groups)),
            "original_wrong": int(y_orig.sum()),
            "original_correct": int((1 - y_orig).sum()),
            "corrected_wrong": int(y_corr.sum()),
            "corrected_correct": int((1 - y_corr).sum()),
            "unique_questions": unique_questions,
            "unique_generated_sql": unique_sqls,
        },
        "model_comparison": model_rows,
        "ablation_results": ablation_rows,
        "top_xgb_features": top_xgb,
        "top_lr_abs_coefs": top_lr,
        "disagreements": disagreements,
    }
    (art_dir / "experiment_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("Saved model_comparison.csv, ablation_results.csv, corrected artifacts, and experiment_summary.json")


if __name__ == "__main__":
    main()
