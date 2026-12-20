from copy import deepcopy
from io import BytesIO
from pathlib import Path
import os
import sys
import unittest
import xml.etree.ElementTree as ET
from scale_021 import ROOT,HOLD,build,canonical,compile_claims,digest,modules,provenance,read
from osm_intake_021 import ingest_snapshot

BASE=Path(os.environ["O21_BASE"])
class Sink:
    def begin(self,pin): self.rows=[];self.success=False
    def put(self,r): self.rows.append(r)
    def commit(self,r):self.success=True
    def abort(self):self.rows.clear();self.success=False

class ScaleTest(unittest.TestCase):
    def test_edition_or_wrong_physical_manifest(self):
        a,m,r=build(BASE,32)
        b,n,s=build(BASE,32,"B")
        with self.assertRaises(ValueError): read(BASE,a,n)
        with self.assertRaises(ValueError): read(BASE,b,n,expected_edition=r["edition_sha256"])
        self.assertEqual(read(BASE,b,n)["peers"],s["peers"])
    def test_membership_immutable_local_s5_limits(self):
        with self.assertRaises(ValueError):build(BASE,97)
        with self.assertRaises(ValueError):build(BASE,True)
        with self.assertRaises(ValueError):build(BASE,64,strict=True)
    def test_required_turn_side_and_no_accidental_reverse(self):
        raw,decl,_,_=provenance(BASE,32)
        root=ET.fromstring(raw);rel=next(e for e in root.findall("relation") if e.get("id")=="301")
        next(q for q in rel.findall("tag") if q.get("k")=="restriction").set("v","only_straight_on")
        raw=ET.tostring(root,encoding="utf-8");decl["source_sha256"]=digest(raw)
        for layout in ("A","B"):
            blob,m,r=compile_claims(BASE,raw,decl,layout)
            proof=next(x for x in r["source_coverage"] if x["record_id"]=="relation/301/2")
            head,fr,to=proof["binding"]; others=set(next(x["edge"] for x in node["arms"] if x["edge"] not in (fr[0],to[0]))
                for node in r["heads"].values() if node["node"]==head)
            self.assertEqual({t[2] for t in r["denied"] if t[:2]==(head,fr[0])},others)
            self.assertNotIn((head,fr[0],to[0]),r["denied"])
            self.assertEqual(proof["status"],"local-pair-projected")
    def test_stream_intake_stages_and_preserves_excluded_source(self):
        raw,decl,model,_=provenance(BASE,32,"switchback")
        sink=Sink();p=ingest_snapshot(BASE,BytesIO(raw),digest(raw),sink)
        self.assertEqual(p["object_counts"],model["object_counts"])
        self.assertEqual(p["unresolved_unique_source_references"],0)
        self.assertTrue(sink.success)
        item=next(r for r in sink.rows if r["type"]=="relation" and r["id"]==302)
        self.assertEqual(item["members"],[["way",1001,"from"],["way",1002,"via"],["way",1006,"to"]])
        self.assertEqual(item["source_revision"],["relation",302,2])
        with self.assertRaisesRegex(ValueError,"checksum"):ingest_snapshot(BASE,BytesIO(raw),"0"*64,sink)
        self.assertFalse(sink.success);self.assertFalse(sink.rows)
    def test_real_archive_intake_not_compilation(self):
        p=BASE/ROOT/"map_factory_002/Kharkiv-Kosmichna-MF002.osm";sink=Sink()
        with p.open("rb") as f: r=ingest_snapshot(BASE,f,"449d190e21106bb4521faeee3c21f88fb68e0dd0edbe88738e405d54c8d2b656",sink)
        self.assertEqual((r["object_counts"]["node"],r["object_counts"]["way"],r["highway_segments"]),(398,77,407))
        self.assertFalse(r["native_projection"] or r["driving_permission"] or r["source_time_verified_current"])
    def test_address_reissue_in_exact_s8(self):
        a,m,r=build(BASE,64)
        b,n,s=build(BASE,64,address_numbers={"START_DOOR":22})
        self.assertEqual(r["geometry_sha256"],s["geometry_sha256"]);self.assertNotEqual(a,b)
        self.assertEqual({x["claim"]:x["number"] for x in s["addresses"]},{"START_DOOR":22,"END_DOOR":42})
        with self.assertRaises(ValueError):build(BASE,64,address_numbers={"START_DOOR":True})
    def test_source_policy_gap_never_enters_physical_permission(self):
        raw,d,_,_=provenance(BASE,12)
        root=ET.fromstring(raw);ET.SubElement(root.find("way"),"tag",k="unclassified_mode",v="unknown")
        raw=ET.tostring(root);d["source_sha256"]=digest(raw)
        with self.assertRaisesRegex(ValueError,"unclassified"):compile_claims(BASE,raw,d,"A")
    def test_collapsing_signed_levels_is_rejected(self):
        raw,d,_,_=provenance(BASE,32,"switchback")
        d["nodes"]["106"][1]=0
        with self.assertRaises(ValueError):compile_claims(BASE,raw,d,"A")
if __name__=="__main__":unittest.main()
