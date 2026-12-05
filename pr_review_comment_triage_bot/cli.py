"""CLI for PR Review Comment Triage Bot."""
import argparse
import json
from typing import List, Optional
from .core import ReviewTriageBot


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Deduplicate and prioritize PR review comments")
    parser.add_argument("--comments-file", help="Path to JSON file containing PR review comments")
    parser.add_argument("--include-resolved", action="store_true", help="Include already-resolved threads")
    args = parser.parse_args(argv)

    if args.comments_file:
        with open(args.comments_file, "r", encoding="utf-8") as fh:
            comments = json.load(fh)
    else:
        comments = [
            {
                "comment_id": "c1",
                "author": "alice",
                "is_bot": False,
                "path": "src/style.py",
                "line": 12,
                "body": "Nit: rename tmp to result",
                "resolved": False,
            },
            {
                "comment_id": "c2",
                "author": "sec-scanner",
                "is_bot": True,
                "path": "src/db.py",
                "line": 44,
                "body": "SQL injection risk [S608]: use parameterized query instead of f-string",
                "resolved": False,
            },
            {
                "comment_id": "c3",
                "author": "bob",
                "is_bot": False,
                "path": "src/db.py",
                "line": 45,
                "body": "Use parameterized SQL query here to prevent SQL injection:\n```suggestion\ncursor.execute('SELECT * FROM users WHERE id = ?', (uid,))\n```",
                "resolved": False,
            },
            {
                "comment_id": "c4",
                "author": "carol",
                "is_bot": False,
                "path": "src/api.py",
                "line": 5,
                "body": "LGTM!",
                "resolved": False,
            },
        ]

    plan = ReviewTriageBot().triage(comments, include_resolved=args.include_resolved)
    print(json.dumps({
        "total_input": plan.total_input,
        "unresolved_count": plan.unresolved_count,
        "deduplicated_count": plan.deduplicated_count,
        "batches": [
            {
                "path": b.path,
                "max_severity": b.max_severity,
                "total_priority": b.total_priority,
                "items": [
                    {
                        "item_id": i.item_id,
                        "severity": i.severity,
                        "patchable": i.patchable,
                        "merged_comment_ids": i.merged_comment_ids,
                        "priority_score": i.priority_score,
                    }
                    for i in b.items
                ],
            }
            for b in plan.batches
        ],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
