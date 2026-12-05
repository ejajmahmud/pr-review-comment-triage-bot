import contextlib
import io
import json
import os
import tempfile
import unittest
from pr_review_comment_triage_bot import ReviewTriageBot
from pr_review_comment_triage_bot.cli import main


class TestPrReviewCommentTriageBot(unittest.TestCase):
    def test_filters_resolved_and_acknowledgement_comments(self):
        comments = [
            {"comment_id": "1", "path": "a.py", "line": 1, "body": "LGTM!", "resolved": False},
            {"comment_id": "2", "path": "a.py", "line": 5, "body": "Fix bug", "resolved": True},
            {"comment_id": "3", "path": "a.py", "line": 10, "body": "Unhandled exception here", "resolved": False},
        ]
        plan = ReviewTriageBot().triage(comments)
        self.assertEqual(plan.unresolved_count, 1)
        self.assertEqual(plan.ordered_items[0].primary_comment_id, "3")

    def test_deduplicates_bot_and_human_comments_by_proximity_and_overlap(self):
        comments = [
            {"comment_id": "b1", "author": "bot", "is_bot": True, "path": "db.py", "line": 20, "body": "SQL injection risk: parameterize query"},
            {"comment_id": "h1", "author": "dev", "is_bot": False, "path": "db.py", "line": 22, "body": "Please parameterize query to avoid SQL injection"},
        ]
        plan = ReviewTriageBot().triage(comments)
        self.assertEqual(plan.deduplicated_count, 1)
        item = plan.ordered_items[0]
        self.assertEqual(item.primary_comment_id, "h1")
        self.assertEqual(set(item.merged_comment_ids), {"b1", "h1"})
        self.assertEqual(item.severity, "BLOCKER")

    def test_deduplicates_by_shared_rule_code(self):
        comments = [
            {"comment_id": "1", "author": "ruff", "is_bot": True, "path": "x.py", "line": 8, "body": "[S608] Possible query issue"},
            {"comment_id": "2", "author": "bandit", "is_bot": True, "path": "x.py", "line": 9, "body": "Rule S608 triggered on string format"},
        ]
        plan = ReviewTriageBot().triage(comments)
        self.assertEqual(plan.deduplicated_count, 1)
        self.assertEqual(plan.ordered_items[0].rule_codes, ["S608"])

    def test_suggestion_block_extraction_marks_patchable(self):
        comments = [
            {
                "comment_id": "1",
                "path": "app.py",
                "line": 15,
                "body": "Use safe lookup:\n```suggestion\nval = data.get('k')\n```",
            }
        ]
        plan = ReviewTriageBot().triage(comments)
        item = plan.ordered_items[0]
        self.assertTrue(item.patchable)
        self.assertEqual(item.suggested_patch, "val = data.get('k')")

    def test_file_locality_batches_prioritize_blocker_file_first(self):
        comments = [
            {"comment_id": "1", "path": "ui.py", "line": 3, "body": "Nit: typo in label"},
            {"comment_id": "2", "path": "auth.py", "line": 40, "body": "Hardcoded secret credential detected"},
            {"comment_id": "3", "path": "auth.py", "line": 80, "body": "Add unit test coverage"},
        ]
        plan = ReviewTriageBot().triage(comments)
        self.assertEqual([b.path for b in plan.batches], ["auth.py", "ui.py"])
        self.assertEqual(len(plan.batches[0].items), 2)

    def test_cli_default_and_json_file(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["deduplicated_count"], 2)
        self.assertEqual(data["batches"][0]["path"], "src/db.py")

        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "c.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump([{"comment_id": "x", "path": "m.py", "line": 1, "body": "Fix crash"}], fh)
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = main(["--comments-file", p])
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(buf2.getvalue())["deduplicated_count"], 1)
