import contextlib
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import map_factory_016 as m


class Integration(unittest.TestCase):
    def test_all_expected_nodes_and_typed_handoffs(self):
        p=m.plan("campaign")
        self.assertEqual(len(p),13)
        self.assertTrue(set(m.ENTRY)<=p.keys())
        self.assertEqual(p["runtime-boundary"]["after"],["platform","provider"])
        self.assertEqual(p["road-comparator"]["after"],["road"])

    def test_scope_profile(self):
        self.assertEqual(set(m.plan("compat")),{"platform","provider","runtime-boundary"})
        self.assertNotIn("navigation",m.plan("compile"))
        self.assertIn("resources",m.plan("compile"))

    def test_json_duplicate_is_rejected(self):
        with self.assertRaisesRegex(ValueError,"duplicate"):
            m.strict(b'{"a":1,"a":2}')

    def test_live_route_claim_is_rejected(self):
        with self.assertRaisesRegex(ValueError,"scope"):
            m.require_blocked({"native_SetDestination_or_RouteCalculation":True})

    def test_live_atlas_claim_is_rejected(self):
        with self.assertRaisesRegex(ValueError,"scope"):
            m.require_blocked({"live_atlas":True})

    def test_promotion_claim_is_rejected(self):
        with self.assertRaisesRegex(ValueError,"promoted"):
            m.require_blocked({"gates_promoted":["E01"]})

    def test_denied_media_member(self):
        with TemporaryDirectory() as d:
            p=Path(d)
            (p/"notes.iso").write_bytes(b"arbitrary")
            with self.assertRaisesRegex(ValueError,"staging"):
                m.inventory(p)

    def test_symlink_member_refused_without_following(self):
        with TemporaryDirectory() as d:
            p=Path(d)
            (p/"good").write_bytes(b"00")
            (p/"link").symlink_to("good")
            with self.assertRaisesRegex(ValueError,"unsafe"):
                m.inventory(p)

    def test_compare_not_one_build(self):
        with TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError,"different build roots"):
                m.compare(Path(d), Path(d))

    def test_reject_mixed_physical_author_without_readers(self):
        pdx={"graph_sha256":m.CORNER}
        old={"fictional_graph_sha256":m.CORNER}
        left={"PARCEL-31.NON_DRIVABLE.page":b"a","PARCEL-47.NON_DRIVABLE.page":b"b"}
        right={**left,"PARCEL-47.NON_DRIVABLE.page":b"bb"}
        with self.assertRaisesRegex(ValueError,"different physical page bytes"):
            m.check_matching_titles(pdx,old,left,right,None,None)

    def test_no_role_count_inflation(self):
        roles=m.role_ledger()
        self.assertEqual(len(roles),12)
        self.assertEqual(sum(r["strict_h26"]=="held disabled only" for r in roles.values()),8)
        self.assertEqual(roles["PDX"]["strict_h26"],"partial")

    def test_release_guard_status_is_programmatic(self):
        r=subprocess.run([sys.executable,"-B",str(m.HERE/"map_factory_016.py"),"release-guard"],capture_output=True)
        self.assertEqual(r.returncode,3)
        obj=json.loads(r.stdout)
        self.assertEqual(obj["release"],m.NO_GO)
        self.assertIs(obj["installable"],False)

    def test_missing_artifact_exits_without_result(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"never.NON_DRIVABLE"
            with contextlib.redirect_stderr(StringIO()) as s:
                self.assertEqual(m.main(["run","--output",str(p)]),2)
            self.assertIn("missing inputs",s.getvalue())
            self.assertFalse(p.exists())


if __name__=="__main__": unittest.main()
