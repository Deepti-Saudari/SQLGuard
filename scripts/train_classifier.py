"""Train and evaluate the SQLGuard classifier with database-held-out validation."""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    brier_score_loss,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupKFold, GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler


def build_estimator(model_type: str):
    if model_type == "logreg":
        return make_pipeline(
            StandardScaler(),
            LogisticRegression(class_weight="balanced", max_iter=2000, random_state=42),
        )
    if model_type == "rf":
        return RandomForestClassifier(
            n_estimators=200,
            max_depth=6,
            class_weight="balanced",
            random_state=42,
        )
    if model_type == "xgboost":
        from xgboost import XGBClassifier

        return XGBClassifier(
            n_estimators=150,
            max_depth=4,
            learning_rate=0.08,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="logloss",
            random_state=42,
        )
    raise ValueError(f"Unknown model_type: {model_type}")


def cross_validate_grouped(X: pd.DataFrame, y: pd.Series, groups: list[str], model_type: str) -> dict:
    n_groups = len(set(groups))
    n_splits = min(5, n_groups)
    gkf = GroupKFold(n_splits=n_splits)
    oof_probs = np.zeros(len(y), dtype=float)
    for train_idx, test_idx in gkf.split(X, y, groups):
        if y.iloc[train_idx].nunique() < 2:
            oof_probs[test_idx] = 0.5
            continue
        est = build_estimator(model_type)
        est.fit(X.iloc[train_idx], y.iloc[train_idx])
        oof_probs[test_idx] = est.predict_proba(X.iloc[test_idx])[:, 1]
    preds = (oof_probs >= 0.5).astype(int)
    return {
        "model_type": model_type,
        "folds": n_splits,
        "precision": round(float(precision_score(y, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y, preds, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y, oof_probs)), 4) if y.nunique() == 2 else None,
        "brier_score": round(float(brier_score_loss(y, oof_probs)), 4),
        "uncertain_band_rate": round(float(((oof_probs >= 0.3) & (oof_probs <= 0.7)).mean()), 4),
        "oof_probs": oof_probs,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", help="JSONL from label_dataset.py")
    parser.add_argument("--model-out", default="artifacts/sqlguard.joblib")
    parser.add_argument("--model-type", default="auto", choices=["auto", "logreg", "rf", "xgboost"])
    parser.add_argument("--metrics-out", default="artifacts/eval_results.json")
    args = parser.parse_args()

    rows = [json.loads(line) for line in Path(args.dataset).read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(rows) < 20 or len({int(row["wrong"]) for row in rows}) < 2:
        raise SystemExit("Need at least 20 labeled rows and examples from both classes.")
    groups = [row["database_id"] for row in rows]
    if len(set(groups)) < 3:
        raise SystemExit("Need at least 3 database IDs for a meaningful database-held-out split.")

    feature_names = sorted(rows[0]["features"])
    X = pd.DataFrame([{key: float(row["features"].get(key, 0.0)) for key in feature_names} for row in rows])
    y = pd.Series([int(row["wrong"]) for row in rows])

    candidates = ["logreg", "rf", "xgboost"] if args.model_type == "auto" else [args.model_type]
    results = {}
    for candidate in candidates:
        try:
            results[candidate] = cross_validate_grouped(X, y, groups, candidate)
        except ImportError:
            if candidate == args.model_type:
                raise

    best_name = max(results, key=lambda k: (results[k]["f1"], -(results[k]["brier_score"])))
    best_cv = results[best_name]

    # Single GroupShuffleSplit holdout report for human-readable summary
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
        holdout_est = build_estimator(best_name)
        holdout_est.fit(X.iloc[train_idx], y.iloc[train_idx])
        holdout_pred = holdout_est.predict(X.iloc[test_idx])
        print(f"Holdout split report ({best_name}):")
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
            f"F1={clean['f1']:.3f} AUC={clean['roc_auc']:.3f} Brier={clean['brier_score']:.3f} "
            f"Uncertain[0.3-0.7]={clean['uncertain_band_rate']*100:.1f}%"
        )

    final_model = build_estimator(best_name)
    final_model.fit(X, y)

    output = Path(args.model_out)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": final_model,
            "features": feature_names,
            "model_type": best_name,
            "metrics": summary[best_name],
            "all_model_metrics": summary,
            "dataset_size": len(rows),
            "database_count": len(set(groups)),
        },
        output,
    )
    print(f"Saved best model ({best_name}) to {output}")

    metrics_path = Path(args.metrics_out)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.write_text(json.dumps({"selected": best_name, "models": summary}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
