from copy import deepcopy
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

import replay_resources_021 as replay
import resource_factory_021 as r
from scale_021 import build,read
from zone_projection_021 import historical,projection

BASE20=Path(os.environ["OMEGA021_BASE20"])
BASE18=Path(os.environ["OMEGA021_BASE18"])
BASE17=Path(os.environ["OMEGA021_BASE17"])
BASE16=Path(os.environ["OMEGA021_BASE16"])


class Factory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        replay.setup(BASE20,BASE18,BASE17)
        cls.old,*_=r.modules()
        cls.data={}
        for n,layout in ((12,"A"),(32,"A"),(32,"B"),(64,"A"),(96,"A"),(96,"B")):
            blob,manifest,_=build(BASE20,n,layout)
            road=read(BASE20,blob,manifest)
            spec=r.terrace_spec(road,n)
            wires,report=r.compile_profile_resources(BASE16,road,spec)
            cls.data[n,layout]=(road,spec,wires,report)

    def test_real_physical_counts_all_scales(self):
        for (n,_),(road,spec,wires,report) in self.data.items():
            with self.subTest(parcels=n):
                self.assertEqual(report["search"]["physical_named_S7"],6*n+1)
                self.assertEqual(report["parcels"],n)
                self.assertEqual(report["pdx_rows"],(2,2))
                self.assertEqual(report["explicit_ildirections"],16)
                self.assertEqual(len(wires),10)
                self.assertEqual(report["cartographic_roles_emitted"],9)
                self.assertFalse(report["live_oem_open"])
                self.assertNotIn("ZONE.CFG",wires)
                self.assertNotIn("ABC",wires)

    def test_byte_compatibility_at_existing_bound(self):
        road,spec,wires,_=self.data[12,"A"]
        self.assertEqual(self.old.terrace_spec(road),spec)
        old,_=self.old.compile_pack(BASE16,road,spec)
        self.assertEqual(old,wires)

    def test_ab_readback_remaps_actual_links_not_labels(self):
        a,b=(self.data[96,x] for x in "AB")
        v0=r.verify_profile_resources(*a[:3])[0]
        v1=r.verify_profile_resources(*b[:3])[0]
        self.assertEqual(replay.exact_civic_hash(v0),replay.exact_civic_hash(v1))
        self.assertNotEqual(a[0]["revision_sha256"],b[0]["revision_sha256"])
        self.assertNotEqual(v0["by_rd"],v1["by_rd"])
        self.assertEqual(v0["search"].find(b"GROUND TERRACE LAB",b"LAB AP",exact=False)[0][0],0)
        self.assertEqual(v0["search"].find(b"GROUND TERRACE LAB",b"LAB AP"),())

    def test_every_cross_edition_member_is_refused(self):
        a,b=(self.data[32,x] for x in "AB")
        for role in sorted(a[2]):
            with self.subTest(role=role),self.assertRaises(ValueError):
                r.verify_profile_resources(a[0],a[1],{**a[2],role:b[2][role]})

    def test_ordinary_cty_without_owned_rd_has_no_cl_root(self):
        road,spec,wires,report=self.data[64,"A"]
        spec=deepcopy(spec)
        spec["localities"].append(dict(id="ZZZ",name="TERRACE LAB",wire_label="NO ROAD OWNER"))
        wires2,report2=r.compile_profile_resources(BASE16,road,spec)
        self.assertEqual(report2["search"]["cty_total"],3)
        self.assertEqual(report2["search"]["search_domains"],2)
        self.assertEqual(report2["search"]["cty_without_search_root"],[2])
        d,_=r.verify_profile_resources(road,spec,wires2)
        self.assertFalse(d["search"].find(b"NO ROAD OWNER",b"LAB APPROACH"))

    def test_primary_and_secondary_selectors_are_independent(self):
        road,spec,wires,_=self.data[64,"A"]
        base=r.verify_profile_resources(road,spec,wires)[0]
        for which,unchanged in (("primary",-1),("secondary",-2)):
            with self.subTest(which=which):
                edit=deepcopy(spec)
                edit["catalogs"][0][which][0][1]=6
                ws,rep=r.compile_profile_resources(BASE16,road,edit)
                self.assertEqual({k for k in wires if wires[k]!=ws[k]},{"PDX"})
                self.assertEqual(rep["pdx_rows"],(2,2))
                d,_=r.verify_profile_resources(road,edit,ws)
                self.assertEqual(base["pdx"]["categories"][9170][unchanged],
                                 d["pdx"]["categories"][9170][unchanged])
                with self.assertRaisesRegex(ValueError,"independent plan"):
                    r.verify_profile_resources(road,spec,ws)

    def test_directional_corners_no_reciprocal_completion(self):
        road,spec,wires,_=self.data[96,"A"]
        d,_=r.verify_profile_resources(road,spec,wires)
        edges={(o,row[0]) for o,rows in d["corners"].items() for row in rows}
        self.assertIn((0,3),edges)
        self.assertNotIn((3,0),edges)
        sparse=deepcopy(spec)
        sparse["corners"].pop()
        ws,rt=r.compile_profile_resources(BASE16,road,sparse)
        self.assertNotIn("IOF",ws)
        self.assertNotIn("IL",ws)
        self.assertEqual(rt["explicit_ildirections"],0)
        with self.assertRaisesRegex(ValueError,"role combination"):
            r.verify_profile_resources(road,sparse,wires)

    def test_bridges_structural_and_witness_limits_separate(self):
        _,road=replay.bridge_road(BASE18,BASE17,BASE16,"A")
        s=self.old.bridge_spec(road)
        api=r.corner_coverage(road,s)
        self.assertFalse(api["iof_il_emitted"])
        self.assertEqual(api["owners_held"]["UPPER_LANE"]["typed_neighbor_candidates"],0)
        self.assertEqual(api["owners_held"]["ELM_BRIDGE"]["typed_neighbor_candidates"],4)
        self.assertEqual(api["owners_held"]["ELM_BRIDGE"]["explicit_directions"],0)

    def test_exact_s8_side_parity_position_suffix_and_level(self):
        road,spec,wires,_=self.data[12,"A"]
        for k,bad in (("position",3),("parity","ODD"),("number","42A"),
                      ("side",1),("access","GEOMETRY"),("doorway_xy",[0,0])):
            edit=deepcopy(spec)
            self.assertEqual(edit["addresses"][0]["number"],"42")
            edit["addresses"][0][k]=bad
            with self.subTest(field=k),self.assertRaises(ValueError):
                r.verify_profile_resources(road,edit,wires)
        edit=deepcopy(spec)
        edit["addresses"][0]["endpoints"][1][1][2]=2
        with self.assertRaisesRegex(ValueError,"orientation/level"):
            r.verify_profile_resources(road,edit,wires)

    def test_physical_rd_extent_and_s7_damage_are_not_equivalent(self):
        road,spec,wires,_=self.data[96,"B"]
        d=bytearray(wires["RD"]);d[102]^=1
        with self.assertRaisesRegex(ValueError,"bounding box"):
            r.verify_profile_resources(road,spec,{**wires,"RD":bytes(d)})
        target=deepcopy(road)
        p,raw=next(iter(target["pages"].items()))
        dirty=bytearray(raw)
        a7=struct.unpack_from("<H",dirty,28)[0]
        dirty[a7+2]=255
        target["pages"][p]=bytes(dirty)
        with self.assertRaisesRegex(ValueError,"physical S7 row"):
            r.verify_profile_resources(target,spec,wires)

    def test_requires_exact_provenance_and_receipt_names(self):
        road,spec,wires,_=self.data[12,"A"]
        bad=deepcopy(spec);bad["source_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"exact road source"):
            r.verify_profile_resources(road,bad,wires)
        with self.assertRaisesRegex(ValueError,"role combination"):
            r.verify_profile_resources(road,spec,{**wires,"ZONE.CFG":b"made up"})

    def test_original_ordinary_zone_is_not_author_necessity_claim(self):
        road,spec,wires,_=self.data[96,"A"]
        d=historical(BASE20)
        p=projection(wires,d)
        self.assertEqual(len(d["control_receipts"]),8)
        self.assertTrue(d["abc_separate_lookup_role"])
        self.assertEqual(p["held_projected_roles"],["ABC"])
        self.assertEqual(p["original_shapes_agree"],9)
        self.assertEqual(p["cold_default_shape_mismatches"],["CTY","IL","IOF"])
        self.assertFalse(p["zone_cfg_emitted"])
        self.assertTrue(p["author_zone_necessity_not_proven"])

    def test_changed_address_numbers_bind_new_resources(self):
        road,_,w0,_=self.data[32,"A"]
        no={"START_DOOR":23,"END_DOOR":42}
        blob,m,_=build(BASE20,32,"A",address_numbers=no)
        road2=read(BASE20,blob,m)
        s=r.terrace_spec(road2,32,address_numbers=no)
        w1,proof=r.compile_profile_resources(BASE16,road2,s)
        self.assertEqual(set(w0),set(w1))
        self.assertNotEqual(w0["PDX"],w1["PDX"])
        self.assertEqual(proof["s8_claims"],2)
        self.assertNotEqual(road["container_sha256"],road2["container_sha256"])
        self.assertEqual(road["metrics"],road2["metrics"])

    def test_cli_emits_disabled_members_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst=Path(tmp)/"T32.NON_DRIVABLE"
            command=["--base20",str(BASE20),"--base18",str(BASE18),"--base17",str(BASE17),"--base16",str(BASE16),
                     "compile","--parcels","32","--output",str(dst)]
            import subprocess,sys
            cli=(sys.executable,"-B",str(Path(replay.__file__)),*command)
            p=subprocess.run(cli,capture_output=True,check=True)
            data=json.loads(p.stdout)
            for role,receipt in data["files"].items():
                name=role+".NON_DRIVABLE."+("logical" if role=="RD" else "zip1")
                self.assertEqual(r.sha((dst/name).read_bytes()),receipt["sha256"])
            p=subprocess.run(cli,capture_output=True,check=False)
            self.assertEqual(p.returncode,2)


if __name__=="__main__":
    unittest.main()
