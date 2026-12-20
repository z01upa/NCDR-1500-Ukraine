"""Causally discriminating road/compiler tests, all held and offline."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET
import json
import os
import subprocess
import sys
import unittest

import profile_019 as road


def edit(raw, config, f):
    r=ET.fromstring(raw)
    f(r)
    b=ET.tostring(r,encoding="utf-8",xml_declaration=True)+b"\n"
    d=deepcopy(config); d["source_sha256"]=road.digest(b)
    return b,d


class ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.paths=[Path(os.environ["OMEGA019_BASE"+n]) for n in ("18","17","16")]
        except KeyError as e:
            raise RuntimeError("Set OMEGA019_BASE18, OMEGA019_BASE17, OMEGA019_BASE16 to exact pinned checkouts") from e
        cls.b18,cls.b17,cls.b16=cls.paths
        _,cls.writer=road.load_pinned(cls.b18)
        cls.raw,cls.conf,cls.neutral,cls.src=road.make_region()
        cls.shared,cls.layouts=road.compile_case(*cls.paths,cls.raw,cls.conf)

    def test_size_bounds_are_explicit_and_not_bool(self):
        for n in [True,1,17,2.5]:
            with self.subTest(n=n),self.assertRaises(ValueError):
                road.make_region(n)
        with self.assertRaises(ValueError):
            road.make_region(3,"unattested")

    def test_signature_does_not_accept_spoofed_source_hash(self):
        d=deepcopy(self.conf); d["source_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"exact reviewed"):
            road.project_region(self.raw,d)

    def test_fictional_scope_is_actual_root_attribute(self):
        b,d=edit(self.raw,self.conf,lambda r:r.set("generator","other input"))
        b=b.replace(b"<osm ",b"<!-- OMEGA019 SYNTHETIC CONTROL NON_DRIVABLE -->\n<osm ",1)
        d["source_sha256"]=road.digest(b)
        with self.assertRaisesRegex(ValueError,"not a declared"):
            road.project_region(b,d)

    def test_unknown_movement_tag_is_kept_as_unclassified_no_binary(self):
        b,d=edit(self.raw,self.conf,lambda r:ET.SubElement(r.find("way"),"tag",k="incline",v="15%"))
        m,_,_=road.neutral_osm(b)
        q=next(x for x in m["obligations"] if x["owner"][:2]==["way",1001])
        self.assertEqual(q["unclassified"],["incline"])
        with self.assertRaisesRegex(ValueError,"unclassified semantics"):
            road.project_region(b,d)

    def test_dangling_relation_member_is_retained_and_refused(self):
        b,d=edit(self.raw,self.conf,lambda r:r.find("relation").find("member").set("ref","999999"))
        m,_,_=road.neutral_osm(b)
        self.assertEqual(m["missing"],[dict(owner=["relation",301,2],ordinal=0,target=["way",999999,"from"])])
        with self.assertRaisesRegex(ValueError,"dangling references"):
            road.project_region(b,d)

    def test_dangling_way_ref_not_lost_or_invented(self):
        b,d=edit(self.raw,self.conf,lambda r:r.find("way").find("nd").set("ref","999999"))
        m,_,_=road.neutral_osm(b)
        self.assertEqual(m["missing"][0]["target"],["node",999999,""])
        n=next(v for v in m["segments"] if v["id"]==[1001,4,0])
        self.assertFalse(n["resolved"])
        self.assertEqual(n["endpoints"][0],[999999,None])
        with self.assertRaisesRegex(ValueError,"dangling"):
            road.project_region(b,d)

    def test_top_level_object_order_does_not_change_logical_keys(self):
        b,d=edit(self.raw,self.conf,lambda r:r.__setitem__(slice(None),list(reversed(r))))
        m,s=road.project_region(b,d)
        self.assertEqual(s,self.src)
        self.assertEqual(m["object_sha256"],self.neutral["object_sha256"])
        self.assertNotEqual(m["source_sha256"],self.neutral["source_sha256"])
        t=self.writer.compile_profile(self.b17,self.b16,s,"A")[0]
        self.assertEqual(t,self.layouts["A"][0])

    def test_equal_xy_collocated_different_z_is_not_an_incidence(self):
        a=self.shared["outputs"][0]["independent_levels"]
        self.assertEqual(len(a),1)
        self.assertEqual({r[2] for r in a[0]["heads"]},{0,2})
        self.assertEqual(len({r[0] for r in a[0]["heads"]}),2)

    def test_equal_xy_equal_z_forbidden_by_ordinary_reader(self):
        d=deepcopy(self.conf); d["nodes"]["106"][1]=0
        _,s=road.project_region(self.raw,d)
        with self.assertRaises(ValueError):
            self.writer.compile_profile(self.b17,self.b16,s,"A")

    def test_via_way_order_kept_as_explicit_hold(self):
        item=next(e for e in self.neutral["ledger"] if e["id"]=="relation/302/2")
        self.assertEqual(item["policy_record"]["members"],
                         [["way",1001,"from"],["way",1002,"via"],["way",1006,"to"]])
        self.assertEqual(item["outcome"],"hold")
        for x in self.shared["outputs"]:
            self.assertIn(item["id"],x["held"])

    def test_single_segment_seam_veto_mirrored(self):
        for _,_,loaded in self.layouts.values():
            v=loaded["veto"]
            self.assertEqual({(side,p) for _,side,p in v},{(1,"P01"),(1,"P02")})
            self.assertEqual(len(v),2)

    def test_multisegment_direction_does_not_become_unproved_native_masks(self):
        b,d,m,s=road.multisegment_control()
        self.assertEqual([x["id"] for x in m["segments"] if x["id"][0]==1102],[[1102,4,0],[1102,4,1]])
        self.assertEqual([x[5:8] for x in s["edges"] if x[5]==1102],[[1102,4,0],[1102,4,1]])
        pack, _=road.compile_case(*self.paths,b,d)
        self.assertTrue(all("way/1102/4" in e["held"] for e in pack["outputs"]))

    def test_no_cross_edition_physical_owner_reuse(self):
        a=self.layouts["A"][0]; b=self.layouts["B"][1]
        with self.assertRaisesRegex(ValueError,"signed local/external endpoint"):
            self.writer.read_profile(a,b,base17=self.b17)
        self.assertNotEqual(self.layouts["A"][2]["addresses"][0]["s5_key"],
                            self.layouts["B"][2]["addresses"][0]["s5_key"])

    def test_declared_input_same_scope_still_requires_exact_address_evidence(self):
        d=deepcopy(self.conf); d["address_claims"][0]["doorway_xy"][1]*=-1
        _,s=road.project_region(self.raw,d)
        with self.assertRaisesRegex(ValueError,"midpoint|approached"):
            self.writer.compile_profile(self.b17,self.b16,s,"A")

    def test_missing_source_version_not_defaulted(self):
        def remove(r): r.find("way").attrib.pop("version")
        b,d=edit(self.raw,self.conf,remove)
        m,_,_=road.neutral_osm(b)
        self.assertIsNone(next(o for o in m["objects"] if o["type"]=="way")["version"])
        with self.assertRaisesRegex(ValueError,"missing source versions"):
            road.project_region(b,d)

    def test_archived_geometric_real_source_is_inspect_only(self):
        ref=self.b18/"research/omega-native-open-blocker-001/map_factory_002/Kharkiv-Kosmichna-MF002.osm"
        a=road.inspect_source(ref.read_bytes(),base18=self.b18)
        self.assertEqual((a["object_counts"]["way"],a["highway_occurrences"]),(77,407))
        self.assertFalse(a["real_MP0_created"])
        self.assertIn("direction-policy-tag-evidence",a["missing_proof"])
        with self.assertRaisesRegex(ValueError,"not a declared"):
            road.project_region(ref.read_bytes(),{})

    def cli(self,*args):
        return subprocess.run([sys.executable,"-B",str(Path(road.__file__).resolve()),
            "--base18",str(self.b18),"family","--base17",str(self.b17),"--base16",str(self.b16),
            *map(str,args)],check=False,capture_output=True)

    def test_strict_holds_via_history_and_writes_nothing(self):
        with TemporaryDirectory() as p:
            dest=Path(p)/"held.NON_DRIVABLE"
            result=self.cli("--strict","--output",dest)
            self.assertEqual(result.returncode,3)
            self.assertIn(b"relation/302/2",result.stderr)
            self.assertEqual(result.stdout,b"")
            self.assertFalse(dest.exists())

    def test_installable_suffix_refused_and_writes_nothing(self):
        with TemporaryDirectory() as p:
            dest=Path(p)/"bad.iso"
            result=self.cli("--output",dest)
            self.assertEqual(result.returncode,2)
            self.assertIn(b"fresh .NON_DRIVABLE",result.stderr)
            self.assertFalse(dest.exists())

    def test_cli_sealed_fresh_publication_ordinary_wire_reopened(self):
        with TemporaryDirectory() as p:
            dest=Path(p)/"held.NON_DRIVABLE"
            result=self.cli("--output",dest)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            self.assertEqual(json.loads(result.stdout),json.loads(road.canonical(self.shared)))
            self.assertEqual(set(x.name for x in dest.iterdir()),{"A.NON_DRIVABLE","B.NON_DRIVABLE"})
            for name in ("A","B"):
                g=self.writer.open_profile(dest/(name+".NON_DRIVABLE"),base17=self.b17)
                self.assertEqual(g["edition_sha256"],self.layouts[name][2]["edition_sha256"])
            rc=self.cli("--output",dest)
            self.assertEqual(rc.returncode,2)

    def test_actual_backend_stays_closed_at_unsupported_archive_size(self):
        b,d,_,_=road.make_region(16,"switchback")
        receipt,acts=road.compile_case(*self.paths,b,d)
        self.assertEqual([g["physical"] for g in receipt["outputs"]],[113,113])
        self.assertEqual([len(g["catalog"]) for g in receipt["outputs"]],[16,16])
        self.assertNotEqual(acts["A"][0],acts["B"][0])
        self.assertTrue(all(not g["binding"]["native_accepted"] for _,_,g in acts.values()))


if __name__=="__main__":
    unittest.main()
