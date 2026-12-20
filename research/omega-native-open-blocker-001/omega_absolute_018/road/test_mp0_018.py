"""Held-byte construction, provenance, negative controls and OSM policy tests."""
import copy
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import mp0_container_018 as m
import mp0_controls_018 as c
import mp0_read_018 as read
import osm_bridge_018 as osm

ROOT=Path(__file__).resolve().parent
LEGACY_OSM=Path("research/omega-native-open-blocker-001/map_factory_002/Kharkiv-Kosmichna-MF002.osm")
LEGACY_OSM_SHA="449d190e21106bb4521faeee3c21f88fb68e0dd0edbe88738e405d54c8d2b656"
A_SHA="9b38e777059625083d48c8bbbbbc8f3a0e5ab8d8a151a66a78fb84b8eb9e6976"
B_SHA="014b3cbf5e9dba38ac98dedfe8db11c558096cd3ba7105271fd164fc17730b99"
TESTBASE17=os.getenv("OMEGA018_BASE")
TESTBASE16=os.getenv("OMEGA018_BASE16")


class ContainerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not TESTBASE17 or not TESTBASE16:
            raise ValueError("Set OMEGA018_BASE and OMEGA018_BASE16 to the exact source commits; no tests skipped")
        cls.base17=Path(TESTBASE17).resolve()
        cls.base16=Path(TESTBASE16).resolve()
        cls.src=m.source_fixture(cls.base17)
        cls.a=m.compile_profile(cls.base17,cls.base16,cls.src,"A")
        cls.b=m.compile_profile(cls.base17,cls.base16,cls.src,"B")
        _,cls.reader=m.library(cls.base17)
        cls.xml=(ROOT/"FICTIONAL-BRIDGES-018.osm").read_bytes()
        cls.cfg=osm.read_config(ROOT/"FICTIONAL-BRIDGES-018.json")
        cls.parse=osm.parse_osm(cls.xml)
        cls.source,cls.log=osm.reviewed_fictional(cls.parse,cls.cfg)
        cls.bridge=tuple(m.compile_profile(cls.base17,cls.base16,cls.source,t) for t in ("A","B"))

    def alter(self, at, value):
        blob=bytearray(self.a[0])
        blob[at:at+len(value)]=value
        return bytes(blob)

    def test_actual_container_profile_A_and_B(self):
        for compiled, pin, order in ((self.a,A_SHA,("A","B","C")),(self.b,B_SHA,("B","A","C"))):
            raw, b, opened=compiled
            self.assertEqual(m.digest(raw),pin)
            self.assertEqual(opened["catalog_order"],order)
            self.assertEqual(list(opened["pages"]),[0,1,2])
            self.assertEqual({k:m.digest(v) for k,v in opened["pages_in_order"].items()},opened["page_sha256"])
            self.assertEqual(dict(zip(order,(x["page_sha256"] for x in b["catalogue"]),strict=True)),opened["page_sha256"])
            self.assertEqual(len(opened["owners"]),18)
            self.assertEqual(len(opened["peers"]),6)
            self.assertEqual(raw[:84],opened["common_prefix"])
            self.assertEqual(raw[84:86],bytes(2))

    def test_real_key_zero_is_owned_and_reissued(self):
        a,b=(x[2] for x in (self.a,self.b))
        au={z["claim"]:z["s5_key"] for z in a["addresses"]}
        bu={z["claim"]:z["s5_key"] for z in b["addresses"]}
        self.assertEqual((au["WEST_EVEN"],au["WEST_ODD"],bu["WEST_EVEN"]),(0,0,4102))
        self.assertEqual({z["part"]:z["parcel"] for z in b["owners"]},b["catalog_by_part"])
        for r in a,b:
            for k,v in r["peers"].items():
                self.assertEqual(r["peers"][v],k)
                self.assertNotEqual(k>>12,v>>12)
            self.assertEqual(len({(h["parcel"],h["ordinal"]) for h in r["heads"].values()}),len(r["heads"]))

    def test_frozen_page_bytes_match_old_layout(self):
        for a in (self.a,self.b):
            old=m.compile_road(self.base17,self.base16,self.src,a[2]["layout"])
            self.assertEqual(a[2]["pages_in_order"],old["pages_in_order"])
            self.assertEqual(a[2]["legacy_projection"],old["legacy_projection"])

    def test_duplicate_and_wrong_spatial_catalogue(self):
        for order, word in ((["A","A","C"],"omit"), (["A","B","D"],"omit"), (["C","A","B"],"excludes")):
            with self.subTest(order=order):
                with self.assertRaisesRegex(ValueError,word):
                    m.compile_profile(self.base17,self.base16,self.src,"A",catalog_order=order)

    def test_header_count_and_disabled_metadata(self):
        samples=[(0,b"SIEMENS","held MP0 envelope"), (64,b"4.4.3","held MP0 envelope"),
                 (86,b"\x04","count"),(90,b"\x00\0\0\0","count"),(110,b"\x01","count"),
                 (112,b"\x02","count"), (114+24*3,b"\x01","auxiliary")]
        for off,value,why in samples:
            with self.subTest(off=off):
                with self.assertRaisesRegex(ValueError,why):
                    read.read_wire(self.alter(off,value),self.reader.read_page)

    def test_contiguous_extent_and_exact_local_bbox(self):
        for off,value,why in ((114+16,struct.pack("<I",197),"extent"),(114,struct.pack("<i",1429),"local S0"),
                              (94,struct.pack("<i",1429),"root")):
            with self.subTest(off=off):
                with self.assertRaisesRegex(ValueError,why):
                    read.read_wire(self.alter(off,value),self.reader.read_page)
        for data in (self.a[0][:-1],self.a[0]+b"x"):
            with self.assertRaises(ValueError):
                read.read_wire(data,self.reader.read_page)

    def test_inflate_reads_only_exact_ordinary_stream(self):
        wire=read.read_wire(self.a[0],self.reader.read_page)
        row=wire.rows[0]
        with self.assertRaisesRegex(ValueError,"zlib"):
            read.read_wire(self.alter(row.start,b"bad!"),self.reader.read_page)
        import zlib
        raw=row.raw
        packed=zlib.compress(raw)
        self.assertEqual(read.inflate(raw,len(raw)),raw)
        self.assertEqual(read.inflate(packed,len(raw)),raw)
        for fragment in (packed[:-1],packed+b"\0",packed+packed):
            if len(fragment)==len(raw):
                continue
            with self.assertRaisesRegex(ValueError,"termination|zlib"):
                read.inflate(fragment,len(raw))

    def test_changed_header_identity_refused(self):
        b=self.alter(32,b"X")
        with self.assertRaisesRegex(ValueError,"prefix"):
            m.read_profile(b,self.a[1],base17=self.base17)

    def test_wrong_numeric_valid_manifest_references_refused(self):
        bad=copy.deepcopy(self.a[1])
        bad["owners"][0]["s5_key"]^=1
        with self.assertRaisesRegex(ValueError,"stale"):
            m.read_profile(self.a[0],bad,base17=self.base17)
        with self.assertRaisesRegex(ValueError,"foreign held MP0 edition"):
            m.read_profile(self.a[0],self.a[1],expected_edition=self.b[2]["edition_sha256"],base17=self.base17)
        with self.assertRaises(ValueError):
            m.read_profile(self.a[0],self.b[1],base17=self.base17)

    def test_address_only_does_not_miss_geometry_cache(self):
        src=copy.deepcopy(self.src)
        src["address_claims"][0]["number"]=102
        a=m.compile_profile(self.base17,self.base16,src,"A")[2]
        old=self.a[2]
        for k in ("geometry_sha256","catalog_order","owners","heads","peers"):
            self.assertEqual(a[k],old[k])
        for k in ("revision_sha256","edition_sha256","container_sha256"):
            self.assertNotEqual(a[k],old[k])
        self.assertEqual([x["number"] for x in a["addresses"] if x["claim"]=="WEST_EVEN"],[102])

    def test_logical_parcel_identifiers_not_on_wire(self):
        src=copy.deepcopy(self.src)
        src["parcels"]={x:i+3400 for i,x in enumerate(sorted(src["parcels"]))}
        raw,_,new=m.compile_profile(self.base17,self.base16,src,"A")
        old=self.a[2]
        self.assertEqual(raw[86:],self.a[0][86:])
        self.assertEqual(new["owners"],old["owners"])
        self.assertEqual(new["revision_sha256"],old["revision_sha256"])
        self.assertNotEqual(new["edition_sha256"],old["edition_sha256"])

    def test_held_policy_fences_new_bytes(self):
        with self.assertRaisesRegex(m.UnrepresentedPolicy,"relation/3010/8"):
            m.compile_profile(self.base17,self.base16,self.src,"A",strict=True)
        with TemporaryDirectory() as tmp:
            out=Path(tmp)/"strict.NON_DRIVABLE"
            p=subprocess.run([sys.executable,"-B",str(ROOT/"mp0_container_018.py"),"--base17",str(self.base17),
                              "build","--base16",str(self.base16),"--output",str(out),"--strict"],
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            self.assertEqual((p.returncode,p.stdout,out.exists()),(3,b"",False))

    def test_two_historical_independent_oracles(self):
        validator=c.old_module(self.base17,"spatial")
        length=c.old_module(self.base17,"metric")
        for r in (self.a,self.b,*self.bridge):
            wire=read.read_wire(r[0],self.reader.read_page)
            self.assertGreater(c.full_breakpoints(wire,validator)[0],0)
            for o in r[2]["owners"]:
                self.assertEqual(length.independent(*(v["typed_xyz"] for v in o["ends"])),o["metric"])

    def test_atomic_reopen_and_mixed_edit(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"A.NON_DRIVABLE"
            original=m.write_profile(p,self.a[0],self.a[1],base17=self.base17)
            self.assertEqual(original,m.open_profile(p,base17=self.base17))
            with self.assertRaisesRegex(ValueError,"fresh"):
                m.write_profile(p,self.b[0],self.b[1],base17=self.base17)
            self.assertEqual((p/m.MP0_NAME).read_bytes(),self.a[0])
            self.assertEqual(set(x.name for x in Path(t).iterdir()),{p.name})
            rejected=Path(t)/"bad.NON_DRIVABLE"
            with self.assertRaises(ValueError):
                m.write_profile(rejected,self.a[0],self.b[1],base17=self.base17)
            self.assertFalse(rejected.exists())
            for name in ("A.iso","B.mp0lab"):
                with self.assertRaisesRegex(ValueError,"fresh"):
                    m.write_profile(Path(t)/name,self.a[0],self.a[1],base17=self.base17)
                self.assertFalse((Path(t)/name).exists())

    def test_bridge_signed_xy_distinction_and_real_policies(self):
        for raw,_,r in self.bridge:
            self.assertEqual((len(r["pages"]),len(r["owners"]),len(r["addresses"]),len(r["peers"])),(2,10,2,4))
            h={q["node"]:q for q in r["heads"].values()}
            self.assertEqual(h["N2"]["typed_xyz"][:2],h["N8"]["typed_xyz"][:2])
            self.assertNotEqual(h["N2"]["typed_xyz"][2],h["N8"]["typed_xyz"][2])
            edge={o["source_occurrence"][0]:o["edge"] for o in r["owners"]}
            self.assertIn(("N2",edge[101],edge[103]),r["denied"])
            self.assertIn((edge[102],1,"WEST"),r["veto"])
            self.assertEqual({q["record_id"] for q in r["source_coverage"] if q["binding"] is None},
                             {"node/7/1","way/107/6"})
        self.assertNotEqual(self.bridge[0][0],self.bridge[1][0])

    def test_bridge_source_sha_and_exact_signed_geometry(self):
        cfg=copy.deepcopy(self.cfg)
        cfg["source_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"exact reviewed"):
            osm.reviewed_fictional(self.parse,cfg)
        cfg=copy.deepcopy(self.cfg)
        cfg["nodes"]["8"][1]=0
        src,_=osm.reviewed_fictional(self.parse,cfg)
        with self.assertRaisesRegex(ValueError,"duplicate typed"):
            m.compile_profile(self.base17,self.base16,src,"A")

    def test_real_published_extract_is_evidence_only(self):
        raw=(self.base17/LEGACY_OSM).read_bytes()
        self.assertEqual(m.digest(raw),LEGACY_OSM_SHA)
        actual=osm.audit(osm.parse_osm(raw))
        self.assertGreater(actual["object_counts"]["node"],200)
        self.assertGreater(actual["highway_ways"],10)
        self.assertFalse(actual["native_traffic_permission_proven"])
        with self.assertRaisesRegex(ValueError,"exact reviewed"):
            osm.reviewed_fictional(osm.parse_osm(raw),self.cfg)

    def test_plain_XML_and_duplicate_tag_rejection(self):
        a=self.xml.replace(b"</way>",b'<tag k="name" v="OVERRIDE"/></way>',1)
        b=b'<!DOCTYPE osm [<!ENTITY a "x">]>'+self.xml
        for raw,message in ((a,"duplicate OSM tag"),(b,"plain OSM XML")):
            with self.assertRaisesRegex(ValueError,message):
                osm.parse_osm(raw)

    def test_unversioned_OSM_is_not_auto_promoted(self):
        raw=self.xml.replace(b' id="1" version="2"',b' id="1"')
        a=osm.parse_osm(raw)
        self.assertEqual(osm.audit(a)["missing_versions"],["node/1"])
        cfg=copy.deepcopy(self.cfg)
        cfg["source_sha256"]=m.digest(raw)
        with self.assertRaisesRegex(ValueError,"missing source versions"):
            osm.reviewed_fictional(a,cfg)

    def test_ordered_relation_members_rejected_as_projectable_after_swap(self):
        old=b'<member type="way" ref="101" role="from"/><member type="node" ref="2" role="via"/><member type="way" ref="103" role="to"/>'
        swapped=b'<member type="way" ref="103" role="to"/><member type="node" ref="2" role="via"/><member type="way" ref="101" role="from"/>'
        wire=self.xml.replace(old,swapped)
        self.assertNotEqual(wire,self.xml)
        a=osm.parse_osm(wire)
        cfg=copy.deepcopy(self.cfg)
        cfg["source_sha256"]=m.digest(wire)
        src,proof=osm.reviewed_fictional(a,cfg)
        rec=next(r for r in src["records"] if r["original"]["id"]==201)
        self.assertEqual((rec["kind"],rec["binding"]),("hold",None))
        self.assertEqual(rec["original"]["members"][0][-1],"to")
        self.assertEqual(next(r for r in proof if r["id"]=="relation/201/5")["outcome"],"hold")

    def test_parsed_mutation_is_not_same_original_snapshot(self):
        a=copy.deepcopy(self.parse)
        a["groups"]["node"][7]["tags"]["barrier"]="bollard"
        with self.assertRaisesRegex(ValueError,"parsed source changed"):
            osm.reviewed_fictional(a,self.cfg)
        with self.assertRaisesRegex(ValueError,"parsed source changed"):
            osm.audit(a)
