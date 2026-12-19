from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import argparse
import os
import subprocess
import sys

import map_factory_009 as f


class FullChain(TestCase):
    def setUp(self):
        self.work=Path(self.enterContext(TemporaryDirectory()))
        self.matrix=b'{"physical_gates_confirmed":0}\n'
        self.enterContext(patch.object(f,"FROZEN_008_MATRIX",f.sha(self.matrix)))

    def build_fixture(self,p):
        p.mkdir()
        f.save(p/f.MATRIX,self.matrix)
        f.save(p/f.MARKER,b"Hold\n")
        f.save(p/"MP0.NON_DRIVABLE.lab",b"synthetic")
        d=dict(schema=f.VERSION,base_commit=f.BASE_008,release=f.NO_GO,lane="h26",
               installable=False,drivable=False,media_generation_available=False,gates_promoted=[],
               roles={r:{"native_accepted":False,"cross_lane_transfer_allowed":False} for r in f.TARGETS},
               inventory=f.inventory(p))
        f.save(p/f.RESULT,f.bytes_json(d))
        return d

    def reports(self):
        xml,edge=dict(bytes=8,sha256="a"*64),dict(bytes=13,sha256="b"*64)
        road,mp0,cap="c"*64,"d"*64,"e"*64
        sem=dict(schema="omega009-osm-semantics-v1",base_commit=f.BASE_008,
                 release="NO_GO",routing_certified=False,semantic_xml=xml,
                 input=dict(road_xml_sha256=road,pbf_sha256="f"*64))
        bind=dict(schema="omega009-mp0-lineage-v1",base_commit=f.BASE_008,release="NO_GO",
                  source_pbf_sha256=sem["input"]["pbf_sha256"],routing_certified=False,
                  independent_physical_readback=True,physical_graph_unchanged=True,
                  semantic_receipt_sha256=f.sha(f.bytes_json(sem)),mp0_sha256=mp0,capsule_sha256=cap,
                  road_xml_sha256=road,semantic_xml_sha256=xml["sha256"],
                  edge_ledger_sha256=edge["sha256"],edge_ledger_bytes=edge["bytes"])
        return sem,bind,mp0,road,xml,edge,cap

    def test_exact_008_frozen_receipts_optional_local(self):
        # This single test intentionally requires pinned repo; no silent skip.
        repo=Path(os.environ.get("OMEGA009_REPO","/nonexistent"))
        with patch.object(f,"FROZEN_008_MATRIX","02445f3766d6b49f6b1e1408c6c8fecb08bb7935cb3bf027fbc2dc07084dc965"):
            md=f.load(f.frozen(repo))
        self.assertEqual(len(md["gates"]),31)
        self.assertEqual(len(md["historical_crosswalk"]),17)

    def test_changed_compiler_child_rejected_before_execution(self):
        path=self.work/"resource_chain_009.py"
        f.save(path,b"raise RuntimeError('must not execute')\n")
        with self.assertRaisesRegex(ValueError,"unpinned"):
            f.run(path)

    def test_semantic_source_and_graph_join(self):
        f.validate_chain(*self.reports())

    def test_semantic_source_from_another_build_refused(self):
        sem,b,mp0,road,xml,edge,cap=self.reports()
        sem["input"]["road_xml_sha256"]="e"*64
        with self.assertRaisesRegex(ValueError,"semantic"):
            f.validate_chain(sem,b,mp0,road,xml,edge,cap)

    def test_numeric_key_for_another_build_refused_even_when_semantics_agree(self):
        sem,b,mp0,road,xml,edge,cap=self.reports()
        b["capsule_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"physical"):
            f.validate_chain(sem,b,mp0,road,xml,edge,cap)

    def test_ledger_changed_even_with_valid_mp0_refused(self):
        sem,b,mp0,road,xml,edge,cap=self.reports()
        edge=dict(edge,bytes=50)
        with self.assertRaisesRegex(ValueError,"physical"):
            f.validate_chain(sem,b,mp0,road,xml,edge,cap)

    def test_native_assertion_from_input_refused(self):
        sem,b,mp0,road,xml,edge,cap=self.reports()
        sem["routing_certified"]=True
        with self.assertRaisesRegex(ValueError,"semantic"):
            f.validate_chain(sem,b,mp0,road,xml,edge,cap)

    def test_release_guard_refuses_to_release_valid_capsule(self):
        target=self.work/"a.NON_DRIVABLE"
        d=self.build_fixture(target)
        self.assertEqual(f.inspect(target),d)
        r,c=f.execute(argparse.Namespace(output=target,action="release-guard"))
        self.assertEqual(c,3)
        self.assertEqual(r["state"],f.NO_GO)
        self.assertFalse(r["media_or_iso_written"])

    def test_no_iso_even_if_rehashed_inventory(self):
        target=self.work/"a.NON_DRIVABLE"
        self.build_fixture(target)
        f.save(target/"image.iso",b"not an image")
        with self.assertRaisesRegex(ValueError,"unexpected"):
            f.inspect(target)

    def test_false_native_acceptance_refused_even_if_manifest_is_canonical(self):
        target=self.work/"a.NON_DRIVABLE"
        d=self.build_fixture(target)
        d["roles"]["PDX"]["native_accepted"]=True
        (target/f.RESULT).write_bytes(f.bytes_json(d))
        with self.assertRaisesRegex(ValueError,"scope"):
            f.inspect(target)

    def test_nested_hardlinks_and_symlinks_refused(self):
        target=self.work/"a.NON_DRIVABLE"
        self.build_fixture(target)
        base=target/"MP0.NON_DRIVABLE.lab"
        other=target/"false"
        os.link(base,other)
        with self.assertRaisesRegex(ValueError,"unique"):
            f.inspect(target)
        other.unlink()
        other.symlink_to(base)
        with self.assertRaisesRegex(ValueError,"unexpected"):
            f.inspect(target)

    def test_rename_cannot_replace_existing_destination(self):
        a=self.work/"one"
        b=self.work/"two"
        a.mkdir(); b.mkdir()
        with self.assertRaises(FileExistsError): f.atomic_rename(a,b)
        b.rmdir();f.atomic_rename(a,b)
        self.assertTrue(b.is_dir());self.assertFalse(a.exists())

    def test_separate_byte_trees_and_empty_directory_drift(self):
        a=self.work/"a.NON_DRIVABLE"
        b=self.work/"b.NON_DRIVABLE"
        self.build_fixture(a); self.build_fixture(b)
        d=f.inspect(a)
        f.compare_files(a,b,{f.RESULT,*d["inventory"]})
        (b/"empty").mkdir()
        with self.assertRaises(ValueError): f.compare_files(a,b,{f.RESULT,*d["inventory"]})

    def test_duplicate_json_and_path_rejected(self):
        with self.assertRaisesRegex(ValueError,"duplicate"): f.load(b'{"a":1,"a":2}')
        for x in ("/tmp/file","foo/../bar","a\\b","a//b","a/-*"):
            self.assertFalse(f.safe_rel(x))

    def test_atlas_prepare_copies_only_pinned_graph_fea_and_receipt(self):
        target=self.work/"a.NON_DRIVABLE"
        d=self.build_fixture(target)
        p=target/f.H26_PAYLOAD/"proof"
        p.mkdir(parents=True)
        lod=f.H26_PAYLOAD+"/proof/GRAPH-DISPLAY-RECEIPT.json"
        f.save(target/lod,b"proof")
        f.save(target/"FEA.NON_DRIVABLE.lab",b"FEA")
        graph=f.sha(b"synthetic")
        d["current"]=dict(graph_mp0_sha256=graph,physical_fea_path="FEA.NON_DRIVABLE.lab",
                          physical_graph_path="MP0.NON_DRIVABLE.lab")
        d["inventory"]=f.inventory(target)
        (target/f.RESULT).write_bytes(f.bytes_json(d))
        out=self.work/"atlas.NON_DRIVABLE"
        with patch.multiple(f,H26_MP0=graph,H26_FEA=f.sha(b"FEA"),H26_LOD_RECEIPT=f.sha(b"proof")):
            p=f.prepare_atlas(target,out)
            self.assertEqual(len(p["artifacts"]),3)
            self.assertFalse(p["native_frame_observed"])
            self.assertEqual((out/"GRAPH-DISPLAY-RECEIPT.json").read_bytes(),b"proof")
            alt=self.work/"bad-atlas.NON_DRIVABLE"
            d["lane"]="semantic"
            (target/f.RESULT).write_bytes(f.bytes_json(d))
            with self.assertRaisesRegex(ValueError,"H26 graph"):
                f.prepare_atlas(target,alt)
            self.assertFalse(alt.exists())

    def test_cli_cannot_mix_new_osm_with_h26(self):
        p=subprocess.run([sys.executable,"-B",str(Path(f.__file__)),
             "build","--repo","unused","--lane","h26","--h26-zip","h26",
             "--mf002-zip","metric","--pbf","fresh","--output",str(self.work/"bad.NON_DRIVABLE")],
             capture_output=True,check=False)
        self.assertEqual(p.returncode,2)
        self.assertIn(b"mixing prohibited",p.stderr)
        self.assertFalse((self.work/"bad.NON_DRIVABLE").exists())
