import argparse
import json
from .core import SQLGuard


def main():
    parser = argparse.ArgumentParser(description="Check AI-generated SQL for semantic risk")
    parser.add_argument("--db", required=True, help="SQLite database file")
    parser.add_argument("--question", required=True)
    parser.add_argument("--sql", required=True)
    parser.add_argument("--model-path", default=None, help="Path to trained .joblib model (or 'none' for heuristic only)")
    parser.add_argument("--review-uncertain", action="store_true", help="Call LLM when classifier probability is in the uncertain band (0.3-0.7)")
    parser.add_argument("--auto-fix", action="store_true", help="Ask LLM for a candidate fix when the query is flagged")
    args = parser.parse_args()
    guard = SQLGuard(model_path=args.model_path)
    report = guard.check(args.question, args.sql, args.db, review_uncertain=args.review_uncertain, auto_fix=args.auto_fix)
    print(json.dumps(report.to_dict(), indent=2, default=str))


if __name__ == "__main__":
    main()
