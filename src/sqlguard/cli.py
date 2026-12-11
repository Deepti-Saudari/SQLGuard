import argparse
import json
from .core import analyze


def main():
    parser = argparse.ArgumentParser(description="Check AI-generated SQL for semantic risk")
    parser.add_argument("--db", required=True, help="SQLite database file")
    parser.add_argument("--question", required=True)
    parser.add_argument("--sql", required=True)
    args = parser.parse_args()
    print(json.dumps(analyze(args.question, args.sql, args.db).to_dict(), indent=2, default=str))


if __name__ == "__main__":
    main()
