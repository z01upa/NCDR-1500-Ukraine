import argparse
from copy import deepcopy
from pathlib import Path
import os
from struct import pack_into
from tempfile import TemporaryDirectory
import unittest

import detached_receipts as extras
import map_factory_006 as writer
import registry_contract as c
import registry_readback as reader


HERE = Path(__file__).resolve().parent
REPO = Path(os.getenv("MF006_REPO") or str(HERE.parents[2]))
CONTROL = "map_factory_002/Kharkiv-Kosmichna-MF002.osm"
OSM = b'''<?xml version="1.0" encoding="UTF-8"?>
<osm version="0.6">
<node id="1" version="1" lat="50.0000000" lon="36.2000005"/>
<node id="2" version="1" lat="50.0100000" lon="36.2100000"/>
<node id="3" version="1" lat="50.0200000" lon="36.2200000"/>
<way id="10" version="1"><nd ref="1"/><nd ref="2"/><nd ref="3"/><tag k="highway" v="residential"/></way>
</osm>'''


class ConfigControls(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.path = Path(self.tmp.name)/"cfg.json"
        self.cfg = c.strict((HERE/"kosmichna-control.config.json").read_bytes())

    def tearDown(self):
        self.tmp.cleanup()

    def write(self,cfg):
        self.path.write_bytes(c.pretty(cfg))
        return c.load_config(self.path)

    def test_named_exact_config(self):
        self.assertEqual(self.write(self.cfg), self.cfg)
        self.assertEqual(c.decimal_bbox(self.cfg["bbox_e7"]),
                         ["36.2185000","50.0142000","36.2235000","50.0220000"])

    def test_no_forged_oem_field_or_release_override(self):
        for field in ["release","edition_token","other_path","mount_media"]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.write(dict(self.cfg,**{field:"GO"}))

    def test_strict_decimal_region(self):
        for bbox in ([False,20,30,40],[1,4,1,3],[1,2,3,900_000_001], [1,2,3.0,4]):
            with self.subTest(bbox=bbox), self.assertRaises(ValueError):
                self.write(dict(self.cfg,bbox_e7=bbox))

    def test_no_duplicate_config_or_nan(self):
        for bad in (b'{"profile":"x","profile":"y"}', b'{"box":NaN}', b'{"box":Infinity}'):
            self.path.write_bytes(bad)
            with self.assertRaises(ValueError):
                c.load_config(self.path)

    def test_frozen_does_not_allow_bbox_or_region_retagging(self):
        frozen=c.strict((HERE/"kharkiv-pisochyn.config.json").read_bytes())
        self.assertEqual(self.write(frozen),frozen)
        for change in ({"bbox_e7":[1,2,3,4]},{"region":"ANOTHER"},
                       {"source_sha256":"0"*64},{"pdx":{"mode":True,"reviewed_rows_sha256":"0"*64}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.write(dict(frozen,**change))

    def test_context_distinguishes_equal_bytes_in_two_regions(self):
        snapshot=c.osm_intake(OSM,c.digest(OSM))
        raw={"MP0":b"road-contents"}
        files={c.filenames("MP0"):raw["MP0"]}
        a=writer.shape_registry(self.cfg,raw,files,snapshot,{})
        b=writer.shape_registry(dict(self.cfg,region="DIFFERENT"),raw,files,snapshot,{})
        self.assertNotEqual(a["resource_inventory"]["MP0"]["lab_id"],b["resource_inventory"]["MP0"]["lab_id"])
        self.assertEqual(set(a["resource_inventory"]),set(c.ROLES))
        self.assertEqual(a["resource_inventory"]["PDX"]["state"],"absent_not_a_native_requirement_claim")
        self.assertFalse(a["flags"]["iso_created"])


class SourceControls(unittest.TestCase):
    def test_source_scan(self):
        result=c.osm_intake(OSM,c.digest(OSM),source_ledger=[[10,0,1,2],[10,1,2,3]])
        self.assertEqual(result["object_counts"],{"node":3,"way":1,"relation":0})
        self.assertEqual(result["osm_occurrences_joined"],2)
        self.assertEqual(result["osm_source_heads_joined"],3)
        self.assertEqual(result["quantized_source_heads_sha256"],c.digest(c.canonical([
            [1,3620000,5000000],[2,3621000,5001000],[3,3622000,5002000]])))
        self.assertIn("ODbL",result["license_notice"])

    def test_mixed_source_digest(self):
        with self.assertRaises(ValueError):
            c.osm_intake(OSM,"0"*64)

    def test_pin_is_not_enough_for_incomplete_or_external_xml(self):
        for raw in (OSM.replace(b"<osm",b'<!DOCTYPE osm SYSTEM "not-opened">\n<osm'),
                    OSM.replace(b"</osm>",b"<remark>incomplete</remark></osm>"),
                    OSM.replace(b'id="3"',b'id="1"'),
                    OSM.replace(b"36.2000005",b"36.20000051")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                c.osm_intake(raw,c.digest(raw))

    def test_incomplete_but_self_consistent_straight_selection_rejected(self):
        cfg={"bbox_e7":[362000000,500000000,362300000,500300000]}
        proof=dict(records=[dict(way=10,way_segment=i,source_nodes=[i+1,i+2]) for i in range(2)],
                   excluded_source_incidence={})
        n=reader.straight_source_recount(cfg,OSM,proof)
        self.assertEqual(n["independently_retained"],2)
        with self.assertRaisesRegex(ValueError,"did not retain"):
            reader.straight_source_recount(cfg,OSM,dict(proof,records=proof["records"][:1]))

    def test_source_orientation_negative_even_with_same_endpoints(self):
        for ledger in ([[10,0,2,1]],[[10,2,2,3]],[[11,0,1,2]],[[10,0,1,2],[10,0,1,2]]):
            with self.subTest(ledger=ledger), self.assertRaises(ValueError):
                c.osm_intake(OSM,c.digest(OSM),source_ledger=ledger)


class DetachedPdxControls(unittest.TestCase):
    def fixture(self,mode=2):
        mp0=b"U"*120
        cty=bytearray(450)
        pack_into("<HII",cty,84,3,2,450)
        names=(b"FIXTURE A",b"FIXTURE B")
        plans=[]
        for i,name in enumerate(names):
            loc=94+178*i
            pack_into("<I",cty,loc,i)
            cty[loc+34:loc+34+len(name)]=name
        cty=bytes(cty)
        for i,name in enumerate(names):
            loc=94+178*i
            rsha=c.digest(cty[loc:loc+178])
            w=b"TEST\0CASE\0"+(0).to_bytes(4,"big")+i.to_bytes(4,"big")+name+b"\0SYNTH\0"+bytes(20)
            rows_n=(66,3)[i]
            plans.extend([[i,rsha,w.hex()] for _ in range(rows_n)])
        physical=b"fixture physical CTY"
        raw=c.pretty(plans)
        idx=None
        # Writer is not needed to derive the true grouping of the synthetic control.
        # This ensures cities of 66+3 cross target together, not 67 plus 2.
        body=b"".join(bytes.fromhex(item[2]) for item in plans)
        if mode==2:
            idx=b"".join(n.to_bytes(4,"big") for n in (0,69,0))
        else:
            off=sum(len(bytes.fromhex(item[2])) for item in plans[:66])
            idx=b"".join(n.to_bytes(4,"big") for n in (0,66,0,1,3,off))
        proof=c.pretty(dict(schema="mf005-bound-detached-primary-v1", profile="NON_DRIVABLE",
                          bound_mp0_sha256=c.digest(mp0), physical_cty_sha256=c.digest(physical),
                          cty_sha256=c.digest(cty), input_rows_sha256=c.digest(raw), mode=mode,
                          rows=len(plans), buckets=len(idx)//12, directory_sha256=c.digest(idx),
                          payload_sha256=c.digest(body), native_map_open=False, full_pdx=False, release="NO_GO"))
        return [dict(mode=mode,reviewed_rows_sha256=c.digest(raw)),mp0,physical,cty,raw,idx,body,proof]

    def test_whole_city_run_both_modes(self):
        for mode in (1,2):
            result=reader.inspect_pdx(*self.fixture(mode))
            self.assertEqual(result["primary_buckets"],3-mode)
            self.assertEqual(result["detached_rows"],69)
            self.assertFalse(result["full_pdx"])

    def test_reversed_city_runs_despite_new_input_pin(self):
        f=self.fixture()
        plans=c.strict(f[4])[::-1]
        f[4]=c.pretty(plans)
        f[0]=dict(f[0],reviewed_rows_sha256=c.digest(f[4]))
        with self.assertRaisesRegex(ValueError,"wrong sorted"):
            reader.inspect_pdx(*f)

    def test_wrong_wire_binding_altered_index_etc(self):
        for k in (1,2,5,6):
            f=self.fixture()
            f[k]=f[k][:-1]+bytes([f[k][-1]^1])
            with self.subTest(k=k), self.assertRaises(ValueError):
                reader.inspect_pdx(*f)

    def test_proof_native_claim_rejected(self):
        f=self.fixture()
        f[7]=c.pretty(dict(c.strict(f[7]),native_map_open=True))
        with self.assertRaises(ValueError):
            reader.inspect_pdx(*f)


class OutputControls(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.d=Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_atomic_replay_and_refuse_overwrite(self):
        a,b=(self.d/f"{i}.NON_DRIVABLE" for i in "ab")
        payload={c.filenames("MP0"):b"small detached fixture"}
        writer.write(a,payload)
        writer.write(b,payload)
        gota,id_a=reader.file_inventory(a,set(payload))
        gotb,id_b=reader.file_inventory(b,set(payload))
        self.assertEqual(gota,gotb)
        self.assertFalse(id_a & id_b)
        with self.assertRaisesRegex(ValueError,"refuse to replace"):
            writer.write(a,{c.filenames("MP0"):b"not possible"})

    def test_refuse_iso_and_path_escape(self):
        for p in ("new.iso","held/../outside.lab","/x.lab"):
            with self.subTest(p=p), self.assertRaises(ValueError):
                writer.write(self.d/"new.NON_DRIVABLE",{p:b"not written"})
            self.assertFalse((self.d/"new.NON_DRIVABLE").exists())
        self.assertEqual(list(self.d.iterdir()),[])

    def test_refuse_extra_files_and_symbolic_entries(self):
        out=self.d/"a.NON_DRIVABLE"
        path=c.filenames("MP0")
        writer.write(out,{path:b"fixture"})
        (out/"extra").mkdir()
        with self.assertRaises(ValueError):
            reader.file_inventory(out,{path})
        (out/"extra").rmdir()
        (out/path).unlink()
        target=self.d/"renamed"
        target.write_bytes(b"fixture")
        (out/path).symlink_to(target)
        with self.assertRaises(ValueError):
            reader.file_inventory(out,{path})

    def test_hardlink_not_an_independent_output(self):
        out=self.d/"a.NON_DRIVABLE"
        p=c.filenames("MP0")
        writer.write(out,{p:b"fixture"})
        os.link(out/p,self.d/"another")
        with self.assertRaises(ValueError):
            reader.file_inventory(out,{p})

    def test_detached_evidence_known_names_dont_accept_unpinned_json(self):
        bogus=self.d/"delta.json"
        bogus.write_bytes(c.pretty(dict(schema="mf6-original-type190-tile-census-v1",release="NO_GO")))
        binaries=dict.fromkeys(c.HELD,b"fixture")
        with self.assertRaisesRegex(ValueError,"SHA"):
            extras.check([f"fea-ownership-corpus={bogus}"],binaries,dict(sha256=c.H26_OSM))
        with self.assertRaisesRegex(ValueError,"selector"):
            extras.check([f"unreviewed={bogus}"],binaries,dict(sha256=c.H26_OSM))

    def test_real_straight_entry_and_structural_rejection_after_rehash(self):
        osm=REPO/c.ROOT/CONTROL
        common=dict(repo=REPO, config=HERE/"kosmichna-control.config.json", osm=osm,
                    mf002_zip=None, h26_zip=None, pdx_rows=None, evidence=[])
        values=argparse.Namespace(**common,output=self.d/"checked.NON_DRIVABLE")
        writer.build(values)
        receipt=reader.verify(argparse.Namespace(**vars(values),second=None))
        self.assertEqual(receipt["verification"]["metric_readback"]["logical_edges"],234)
        self.assertEqual(receipt["verification"]["metric_readback"]["physical_s5"],252)
        output=values.output/c.MANIFEST
        original=c.strict(output.read_bytes())
        for fake in ("claim","role","mixed_context"):
            bad=deepcopy(original)
            if fake=="claim":
                bad["flags"]["drivable"]=True
            elif fake=="role":
                bad["resource_inventory"]["MP0"]["lab_id"]=bad["resource_inventory"]["PDX"].get("lab_id")
            else:
                bad["build_context_sha256"]="0"*64
            output.write_bytes(c.pretty(bad))
            with self.subTest(trigger=fake), self.assertRaises(ValueError):
                reader.verify(argparse.Namespace(**vars(values),second=None))


if __name__ == "__main__":
    unittest.main()
