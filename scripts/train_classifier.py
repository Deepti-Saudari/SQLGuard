"""Train, calibrate, and evaluate the SQLGuard classifier with database-held-out validation."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupKFold, GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler


def build_estimator(model_type: str, *, scale_pos_weight: float = 1.0, calibrate: bool = False):
    if model_type == "logreg":
        base = make_pipeline(
            StandardScaler(),
            LogisticRegression(class_weight="balanced", max_iter=2000, random_state=42),
        )
    elif model_type == "rf":
        base = RandomForestClassifier(
            n_estimators=220,
            max_depth=6,
            class_weight="balanced",
            random_state=42,
        )
    elif model_type == "xgboost":
        from xgboost import XGBClassifier

        base = XGBClassifier(
            n_estimators=160,
            max_depth=4,
            learning_rate=0.07,
            subsample=0.9,
            colsample_bytree=0.9,
            scale_pos_weight=scale_pos_weight,
            eval_metric="logloss",
            random_state=42,
        )
    else:
        raise ValueError(f"Unknown model_type: {model_type}")

    if calibrate:
        return CalibratedClassifierCV(base, method="sigmoid", cv=3)
    return base


def cross_validate_grouped(
    X: pd.DataFrame,
    y: pd.Series,
    groups: list[str],
    model_type: str,
    *,
    calibrate: bool = True,
) -> dict:
    n_groups = len(set(groups))
    n_splits = min(5, n_groups)
    gkf = GroupKFold(n_splits=n_splits)
    oof_probs = np.zeros(len(y), dtype=float)
    for train_idx, test_idx in gkf.split(X, y, groups):
        y_train = y.iloc[train_idx]
        if y_train.nunique() < 2:
            oof_probs[test_idx] = 0.5
            continue
        pos = int(y_train.sum())
        neg = int(len(y_train) - pos)
        spw = float(neg / max(1, pos))
        use_cal = calibrate and pos >= 6 and neg >= 6
        est = build_estimator(model_type, scale_pos_weight=spw, calibrate=use_cal)
        est.fit(X.iloc[train_idx], y_train)
        oof_probs[test_idx] = est.predict_proba(X.iloc[test_idx])[:, 1]

    preds = (oof_probs >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, preds, labels=[0, 1]).ravel()
    fpr = float(fp / max(1, fp + tn))
    fnr = float(fn / max(1, fn + tp))
    return {
        "model_type": model_type,
        "calibrated": calibrate,
        "folds": n_splits,
        "precision": round(float(precision_score(y, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y, preds, zero_division=0)), 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "roc_auc": round(float(roc_auc_score(y, oof_probs)), 4) if y.nunique() == 2 else None,
        "brier_score": round(float(brier_score_loss(y, oof_probs)), 4),
        "uncertain_band_rate": round(float(((oof_probs >= 0.3) & (oof_probs <= 0.7)).mean()), 4),
        "oof_probs": oof_probs,
    }


def error_breakdown(rows: list[dict], y: pd.Series, oof_probs: np.ndarray) -> dict:
    preds = (oof_probs >= 0.5).astype(int)
    fp_cases, fn_cases = [], []
    for idx, row in enumerate(rows):
        actual = int(y.iloc[idx])
        pred = int(preds[idx])
        entry = {
            "database_id": row["database_id"],
            "category": row.get("category", "unknown"),
            "prob": round(float(oof_probs[idx]), 3),
            "question": row.get("question", ""),
        }
        if actual == 0 and pred == 1:
            fp_cases.append(entry)
        elif actual == 1 and pred == 0:
            fn_cases.append(entry)
    return {
        "false_positives": len(fp_cases),
        "false_negatives": len(fn_cases),
        "fp_samples": fp_cases[:10],
        "fn_samples": fn_cases[:10],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", help="JSONL from label_dataset.py")
    parser.add_argument("--model-out", default="artifacts/sqlguard.joblib")
    parser.add_argument("--model-type", default="auto", choices=["auto", "logreg", "rf", "xgboost"])
    parser.add_argument("--no-calibrate", action="store_true")
    parser.add_argument("--metrics-out", default="artifacts/eval_results.json")
    args = parser.parse_args()

    raw_text = Path(args.dataset).read_text(encoding="utf-8")
    rows = [json.loads(line) for line in raw_text.splitlines() if line.strip()]
    if len(rows) < 20 or len({int(row["wrong"]) for row in rows}) < 2:
        raise SystemExit("Need at least 20 labeled rows and examples from both classes.")
    groups = [row["database_id"] for row in rows]
    if len(set(groups)) < 3:
        raise SystemExit("Need at least 3 database IDs for a meaningful database-held-out split.")

    feature_names = sorted(rows[0]["features"])
    X = pd.DataFrame([{key: float(row["features"].get(key, 0.0)) for key in feature_names} for row in rows])
    y = pd.Series([int(row["wrong"]) for row in rows])
    calibrate = not args.no_calibrate

    candidates = ["logreg", "rf", "xgboost"] if args.model_type == "auto" else [args.model_type]
    results = {}
    for candidate in candidates:
        try:
            results[candidate] = cross_validate_grouped(X, y, groups, candidate, calibrate=calibrate)
        except ImportError:
            if candidate == args.model_type:
                raise

    best_name = max(results, key=lambda k: (results[k]["f1"], -(results[k]["brier_score"])))
    best_cv = results[best_name]
    err_report = error_breakdown(rows, y, best_cv["oof_probs"])

    splitter = GroupShuffleSplit(n_splits=30, test_size=0.2, random_state=42)
    split = next(
        (
            (train, test)
            for train, test in splitter.split(X, y, groups)
            if y.iloc[train].nunique() == 2 and y.iloc[test].nunique() == 2
        ),
        None,
    )
    if split is not None:
        train_idx, test_idx = split
        pos = int(y.iloc[train_idx].sum())
        neg = int(len(train_idx) - pos)
        holdout_est = build_estimator(best_name, scale_pos_weight=float(neg / max(1, pos)), calibrate=calibrate)
        holdout_est.fit(X.iloc[train_idx], y.iloc[train_idx])
        holdout_pred = holdout_est.predict(X.iloc[test_idx])
        print(f"Holdout split report ({best_name}, calibrated={calibrate}):")
        print(classification_report(
            y.iloc[test_idx], holdout_pred, labels=[0, 1],
            target_names=["likely-correct", "likely-wrong"], zero_division=0,
        ))

    print("Database-held-out GroupKFold comparison:")
    summary = {}
    for name, res in results.items():
        clean = {k: v for k, v in res.items() if k != "oof_probs"}
        summary[name] = clean
        print(
            f"  {name:8s} | P={clean['precision']:.3f} R={clean['recall']:.3f} "
            f"F1={clean['f1']:.3f} FPR={clean['fpr']:.3f} FNR={clean['fnr']:.3f} "
            f"AUC={clean['roc_auc']:.3f} Brier={clean['brier_score']:.3f} "
            f"Uncertain={clean['uncertain_band_rate']*100:.1f}%"
        )
    print(f"Error analysis ({best_name}): FP={err_report['false_positives']}, FN={err_report['false_negatives']}")

    pos_all = int(y.sum())
    neg_all = int(len(y) - pos_all)
    final_model = build_estimator(best_name, scale_pos_weight=float(neg_all / max(1, pos_all)), calibrate=calibrate)
    final_model.fit(X, y)

    dataset_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()[:16]
    feature_hash = hashlib.sha256(",".join(feature_names).encode("utf-8")).hexdigest()[:16]
    version = f"2.0.0-{best_name}-{dataset_hash[:8]}"

    output = Path(args.model_out)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": final_model,
            "features": feature_names,
            "model_type": f"{best_name}{'-calibrated' if calibrate else ''}",
            "version": version,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "dataset_hash": dataset_hash,
            "feature_schema_hash": feature_hash,
            "metrics": summary[best_name],
            "all_model_metrics": summary,
            "error_analysis": err_report,
            "dataset_size": len(rows),
            "database_count": len(set(groups)),
        },
        output,
    )
    print(f"Saved model ({version}) to {output}")

    metrics_path = Path(args.metrics_out)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.write_text(
        json.dumps({"selected": best_name, "version": version, "models": summary, "error_analysis": err_report}, indent=2),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
