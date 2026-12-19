from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from campaign_receipts_008 import bind


class Evidence(unittest.TestCase):
    def row(self):
        return {"id":"MF008-EXAMPLE","status":"supported","level":"component",
                "question":"An operation ran?",
                "inputs":"Pinned local fixture.",
                "outcome":"Expected bytes matched.",
                "next_run":"Repeat in a live context.",
                "receipts":["checked/a.json"]}

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "checked").mkdir()
        self.f = self.root / "checked/a.json"
        self.f.write_text("{}\n")

    def test_byte_changes_and_order_independent(self):
        a = self.row()
        b = dict(a, id="MF008-OTHER")
        before = bind(self.root, [a,b])
        self.assertEqual(before, bind(self.root,[b,a]))
        self.f.write_text("[]\n")
        self.assertNotEqual(before, bind(self.root,[b,a]))

    def test_paths(self):
        for path in ("/etc/passwd", "checked/../a.json", "checked//a.json", "checked/missing.json"):
            with self.subTest(path=path):
                a = dict(self.row(), receipts=[path])
                with self.assertRaises(ValueError):
                    bind(self.root,[a])
        link = self.f.with_name("alias.json")
        link.symlink_to(self.f)
        with self.assertRaises(ValueError):
            bind(self.root, [dict(self.row(), receipts=["checked/alias.json"])])

    def test_prevents_positive_system_or_physical_carryover(self):
        for level in ("system","physical"):
            with self.assertRaises(ValueError):
                bind(self.root, [dict(self.row(), level=level)])
            bind(self.root, [dict(self.row(), level=level,status="unresolved")])

    def test_duplicate_id_invalid_fields(self):
        a = self.row()
        with self.assertRaises(ValueError):
            bind(self.root, [a,deepcopy(a)])
        for k,v in (("status","PASS"),("outcome",""),("receipts",[])):
            with self.assertRaises(ValueError):
                bind(self.root, [dict(a,**{k:v})])
