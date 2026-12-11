"""Train and evaluate a baseline classifier with database-held-out validation."""
import argparse
import json
from pathlib import Path

import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
import joblib


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", help="JSONL from label_dataset.py")
    parser.add_argument("--model-out", default="artifacts/sqlguard.joblib")
    args = parser.parse_args()
    rows = [json.loads(line) for line in Path(args.dataset).read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(rows) < 20 or len({int(row["wrong"]) for row in rows}) < 2:
        raise SystemExit("Need at least 20 labeled rows and examples from both classes.")
    groups = [row["database_id"] for row in rows]
    if len(set(groups)) < 3:
        raise SystemExit("Need at least 3 database IDs for a meaningful database-held-out split.")
    feature_names = sorted(rows[0]["features"])
    X = pd.DataFrame([{key: row["features"].get(key, 0.0) for key in feature_names} for row in rows])
    y = pd.Series([int(row["wrong"]) for row in rows])
    splitter = GroupShuffleSplit(n_splits=30, test_size=0.2, random_state=42)
    split = next(((train, test) for train, test in splitter.split(X, y, groups)
                  if y.iloc[train].nunique() == 2 and y.iloc[test].nunique() == 2), None)
    if split is None:
        raise SystemExit("Could not form a database-held-out split containing both labels; add more balanced labeled databases.")
    train_idx, test_idx = split
    classifier = make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=2000, random_state=42))
    classifier.fit(X.iloc[train_idx], y.iloc[train_idx])
    prediction = classifier.predict(X.iloc[test_idx])
    print(classification_report(y.iloc[test_idx], prediction, labels=[0, 1], target_names=["likely-correct", "likely-wrong"], zero_division=0))
    print(f"Held-out wrong-query F1: {f1_score(y.iloc[test_idx], prediction, zero_division=0):.3f}")
    output = Path(args.model_out)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": classifier, "features": feature_names}, output)
    print(f"Saved model to {output}")


if __name__ == "__main__":
    main()
