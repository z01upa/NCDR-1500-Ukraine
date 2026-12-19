import json
import tempfile
import unittest
from pathlib import Path

from acceptance_007 import build


class AcceptanceTests(unittest.TestCase):
    def test_numbering_and_dependency_order(self):
        with tempfile.TemporaryDirectory() as td:
            x=build(Path(td))
        self.assertEqual([g["gate"] for g in x["gates"]],list(range(1,18)))
        for g in x["gates"]:
            self.assertTrue(all(i < g["gate"] for i in g["unconfirmed_prerequisites"]))
        self.assertEqual(x["gates"][1]["unconfirmed_prerequisites"],(1,))
        self.assertFalse(x["iso_created"])

    def test_forged_pass_is_not_approval(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            q=p/"claim.json"
            q.write_text(json.dumps({"confirmed":17,"acceptance":"GO","origin":"live"}))
            a=build(p)
            self.assertEqual(a["confirmed"],0)
            self.assertIn("NO_GO",a["status"])
            self.assertEqual(len(a["attached_json_files_not_live_approvals"]),1)
            q.write_text('{"not":"the same bytes"}')
            self.assertNotEqual(a,build(p))
            (p/"ACCEPTANCE-007.json").write_text("not indexed into itself")
            self.assertEqual(len(build(p)["attached_json_files_not_live_approvals"]),1)
            (p/"aliased.json").symlink_to(q)
            with self.assertRaisesRegex(ValueError, "regular proof"):
                build(p)
