from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import contextlib
import io
import unittest

import map_factory_017 as m


def meta(revision="1",edition="2",rd=4):
    key=2900
    e={"s5_key":key,"edge":"TEST","street_id":"TEST_ROAD","rd":rd}
    road={"revision_sha256":revision*64,"edition_sha256":edition*64,"owners":[e]}
    pack={"revision_sha256":revision*64,"edition_sha256":edition*64,"edges":{key:e.copy()},
          "s8":{"name":{}}, "street_names":{rd:"TEST ROAD"}}
    scene={"edition_sha256":edition*64,"road_revision_sha256":revision*64,"source_logical_edges":1,"type195_titles":1}
    return road,pack,scene


class Factory(unittest.TestCase):
    def test_positive_exact_join(self):
        x=m.cross_roles(*meta())
        self.assertEqual(x["physical_s5"],1)
        self.assertEqual(x["address_s8_read_back"],1)
        self.assertFalse(x["live_native_map"])

    def test_wrong_resource_edition(self):
        x,y,z=meta()
        y["edition_sha256"]="7"*64
        with self.assertRaisesRegex(ValueError,"identifier"):
            m.cross_roles(x,y,z)

    def test_wrong_scene_edition(self):
        x,y,z=meta()
        z["road_revision_sha256"]="7"*64
        with self.assertRaisesRegex(ValueError,"mixed FEA"):
            m.cross_roles(x,y,z)

    def test_wrong_street_owner(self):
        x,y,z=meta()
        y["edges"][2900]["rd"]=5
        with self.assertRaisesRegex(ValueError,"ownership|differs"):
            m.cross_roles(x,y,z)

    def test_missing_roles_are_never_filled(self):
        r=m.role_report()
        self.assertEqual(len(r),12)
        self.assertEqual(sum("held missing" in v for v in r.values()),5)
        self.assertIn("no accepted MP0",r["MP0"])

    def test_fake_runtime_and_promotion_rejected(self):
        with self.assertRaisesRegex(ValueError,"live"):
            m.blocked({"live_w32a":True})
        with self.assertRaisesRegex(ValueError,"gate"):
            m.blocked({"accepted_gates":["A01"]})

    def test_station_keeps_half_edge_and_correct_sign(self):
        self.assertEqual(m.station((-16,4),(-4,8),2,4),(-10,6))
        self.assertEqual(m.station((8,0),(-8,4),4,4),(-8,4))
        with self.assertRaises(ValueError):
            m.station((0,0),(1,1),3,2)

    def test_actual_binary_inventory_and_symlink_refused(self):
        with TemporaryDirectory() as t:
            p=Path(t)
            (p/"A.NON_DRIVABLE.page").write_bytes(b"example")
            self.assertEqual(list(m.inventory(p)),["A.NON_DRIVABLE.page"])
            (p/"link").symlink_to(p/"A.NON_DRIVABLE.page")
            with self.assertRaisesRegex(ValueError,"unsafe"):
                m.inventory(p)

    def test_installable_filename_rejected(self):
        with TemporaryDirectory() as t:
            p=Path(t)
            (p/"bad.iso").write_bytes(b"not even a file system")
            with self.assertRaisesRegex(ValueError,"installable"):
                m.inventory(p)

    def test_release_cli_returns_3(self):
        env=io.BytesIO()
        stream=io.TextIOWrapper(env,encoding="ascii")
        with patch.object(m.sys,"stdout",stream):
            self.assertEqual(m.main(["release-guard"]),3)
        self.assertIn(b"NO_GO",env.getvalue())

    def test_build_invalid_path_has_no_side_effects(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"bad.iso"
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(m.main(["run","--repo",t,"--output",str(p)]),2)
            self.assertFalse(p.exists())

    def test_negative_control_must_really_refuse(self):
        with self.assertRaisesRegex(ValueError,"accepted"):
            m.observed_rejection(lambda:None)
        def refuse():
            raise ValueError("foreign revision")
        self.assertTrue(m.observed_rejection(refuse))


if __name__=="__main__":
    unittest.main()
