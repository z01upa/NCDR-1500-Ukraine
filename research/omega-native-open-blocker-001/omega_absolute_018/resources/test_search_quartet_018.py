"""Dependency and semantics tests; no actual OEM execution, no original needed."""
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
DEFAULT=HERE.parents[3]
R17=Path(os.environ.get("OMEGA018_BASE17",DEFAULT)).resolve()
R16=Path(os.environ.get("OMEGA018_BASE16",DEFAULT)).resolve()
LEGACY=R17/"research/omega-native-open-blocker-001/omega_absolute_017"
sys.path[:0]=[str(LEGACY/"road"),str(LEGACY/"resources"),str(HERE.parent/"road")]

import author_search_018 as w
import h26_access_intake_018 as intake
import search_read_018 as r
import unified_resources_018 as pack


class QuartetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from mp0_container_018 import compile_profile
        p=LEGACY/"road/ROAD-FIXTURE-017.json"
        cls.source=json.loads(p.read_text(encoding="ascii"))
        cls.layouts=[]
        for label in ("A","B"):
            b,binding,road=compile_profile(R17,R16,cls.source,label)
            files,decoded,idx=pack.compile_pack(R16,road)
            cls.layouts.append((b,binding,road,files,decoded,idx))
        cls.blob,cls.binding,cls.road,cls.files,cls.dec,cls.idx=cls.layouts[0]
        cls.docs=cls.dec["logical"]

    def check(self,adjustments=None,logical=None,search_direct=False):
        data=self.docs if logical is None else logical
        f={**self.files,**(adjustments or {})}
        if search_direct:
            return r.read_search(self.road,data["RD"],data["CTY"],{k:f[k] for k in r.ROLES},data["TYP"])
        return pack.verify(self.road,f)

    def edit(self,role,offset,fmt,num):
        data=bytearray(self.idx.logical[role])
        struct.pack_into(fmt,data,offset,num)
        return {role:w.wrap_zip1(bytes(data))}

    def test_full_ordinary_roles_and_waived_none(self):
        d,q=self.check()
        self.assertEqual(len(pack.NINE),9)
        self.assertEqual(len(pack.TWELVE),12)
        self.assertEqual(len(self.files),10)
        self.assertIn("held",pack.dataset(self.road)["ZONE.CFG"])
        self.assertEqual(d["pdx"]["rows"],(9,8))
        self.assertEqual(q.receipt["accepted_gates"],[])

    def test_eighteen_s7_and_valid_zero_key(self):
        self.assertEqual(self.idx.receipt["physical_named_S7"],18)
        self.assertIn(0,self.idx.find(b"WESTWARD LAB",b"WEST GATE ROAD")[0][1])

    def test_exact_and_prefix_not_equivalent(self):
        self.assertEqual(self.idx.find(b"WESTWARD LAB",b"WEST"),())
        self.assertTrue(self.idx.find(b"WESTWARD LAB",b"WEST",exact=False))
        self.assertEqual(self.idx.find(b"WESTWARD LAB",b"WEST GATE ROAD X"),())
        self.assertEqual(self.idx.receipt["rt_prefix_lookups"],60)

    def test_cty_only_context_not_converted_to_fake_root(self):
        self.assertEqual(self.idx.receipt["cty_without_search_root"],[1,2,3])
        self.assertEqual(self.idx.city_labels,(b"WESTWARD LAB",))
        for c in (b"MIDDLE LAB",b"EASTWARD LAB",b"REGISTERED EMPTY LAB"):
            self.assertEqual(self.idx.find(c,b"WEST GATE ROAD"),())

    def test_different_layout_replays_logical_ownership(self):
        *_,files,d,idx=self.layouts[1]
        self.assertNotEqual(self.files["CT"],files["CT"])
        self.assertNotEqual(self.idx.source.heads_by_rd,idx.source.heads_by_rd)
        self.assertEqual(self.idx.source.source_keys_by_rd,idx.source.source_keys_by_rd)
        self.assertEqual(self.idx.source.names,idx.source.names)
        self.assertEqual(self.dec["street_names"],d["street_names"])

    def test_refuse_actual_mixed_edition_even_when_name_matches(self):
        files=self.layouts[1][3]
        for k in ("CT","CL","RT","RL","CTY","TYP","PDX"):
            with self.subTest(role=k),self.assertRaisesRegex(ValueError,"foreign|edition"):
                self.check({k:files[k]})

    def test_cl_wrong_rt_pointer(self):
        with self.assertRaisesRegex(ValueError,"different RT root"):
            self.check(self.edit("CL",134,"<I",12))

    def test_rt_bounds_checked_not_only_hash(self):
        with self.assertRaisesRegex(ValueError,"inclusive span"):
            self.check(self.edit("RT",98,"<I",0xFFFFFFFF))

    def test_rl_wrong_physical_owner(self):
        with self.assertRaisesRegex(ValueError,"different RD"):
            self.check(self.edit("RL",94,"<I",0xFFFF))

    def test_search_rejects_invalid_subtree(self):
        with self.assertRaisesRegex(ValueError,"child span"):
            self.check(self.edit("CT",95,"<I",0xFFFFFFFF))

    def test_preserve_real_terminator_in_overlapping_names(self):
        words=(b"A",b"AB",b"ABC",b"AD",b"B",b"BETA")
        nodes,_=w.subtree(words)
        actual=r.trie_read(nodes,words)
        self.assertEqual(r.lookup(actual,words,b"A",exact=True),(0,))
        self.assertEqual(r.lookup(actual,words,b"A",exact=False),(0,1,2,3))
        self.assertEqual(r.lookup(actual,words,b"AE",exact=True),())

    def test_separate_two_real_rt_root_windows(self):
        # Lab-only ordinary author unit exercising multiple primary RD domains;
        # the published 017 fixture still keeps its original domain 0.
        rd=bytearray(self.docs["RD"])
        struct.pack_into("<I",rd,154,2)
        data={**self.docs,"RD":bytes(rd)}
        f=w.compile_search(self.road,data["RD"],data["CTY"],data["TYP"])
        q=self.check(f,data,search_direct=True)
        self.assertEqual(q.city_labels,(b"MIDDLE LAB",b"WESTWARD LAB"))
        self.assertIn(1,[i for i,_ in q.find(b"MIDDLE LAB",b"",exact=False)])
        self.assertNotIn(1,[i for i,_ in q.find(b"WESTWARD LAB",b"",exact=False)])

    def test_reject_typed_or_administrative_drift(self):
        wrong=bytearray(self.docs["RD"])
        struct.pack_into("<I",wrong,94,128)
        with self.assertRaisesRegex(ValueError,"outside exact domain"):
            w.compile_search(self.road,bytes(wrong),self.docs["CTY"],self.docs["TYP"])
        wrong=bytearray(self.docs["RD"])
        struct.pack_into("<i",wrong,102,0)
        with self.assertRaisesRegex(ValueError,"extent"):
            w.compile_search(self.road,bytes(wrong),self.docs["CTY"],self.docs["TYP"])

    def test_wrong_companion_typ_not_padding(self):
        wrong=bytearray(self.docs["TYP"])
        wrong[107]=ord("Q")
        with self.assertRaisesRegex(ValueError,"TYP suffix"):
            w.compile_search(self.road,self.docs["RD"],self.docs["CTY"],bytes(wrong))

    def test_physical_zip1_strict_multiple_pages_and_stored_fallback(self):
        raw=random.Random(17).randbytes(4001)+bytes(1500)
        wire=w.wrap_zip1(raw)
        self.assertEqual(r.unpack_physical(wire),(raw,2))
        self.assertEqual(struct.unpack_from("<I",wire,12)[0],3072)
        with self.assertRaisesRegex(ValueError,"ZIP1 boundary"):
            r.unpack_physical(wire+b"0")
        b=bytearray(wire)
        struct.pack_into("<I",b,12,3071)
        with self.assertRaisesRegex(ValueError,"max block"):
            r.unpack_physical(bytes(b))

    def test_release_unsafe_path_cli_refused_without_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/"navigation.iso"
            argv=[sys.executable,"-B",str(HERE/"unified_resources_018.py"),"--base17",str(R17),
                  "--base16",str(R16),"--road-profile","MISSING","--output",str(output)]
            p=subprocess.run(argv,capture_output=True,check=False,timeout=10)
            self.assertEqual(p.returncode,2)
            self.assertEqual(p.stdout,b"")
            self.assertIn(b"fresh .NON_DRIVABLE",p.stderr)
            self.assertFalse(output.exists())

    def test_bounded_private_writer_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/"written.NON_DRIVABLE"
            pack.save(output,self.files,pack.proof(self.road,self.files,self.dec,self.idx))
            before=sha256((output/"CT.NON_DRIVABLE.zip1").read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError,"fresh"):
                pack.save(output,self.layouts[1][3],{})
            self.assertEqual(sha256((output/"CT.NON_DRIVABLE.zip1").read_bytes()).hexdigest(),before)


class Access(unittest.TestCase):
    def test_access_is_never_inferred_from_service_or_foot(self):
        self.assertFalse(intake.clear_vehicle_access({"highway":"service","service":"driveway"}))
        self.assertTrue(intake.clear_vehicle_access({"motor_vehicle":"yes"}))
        self.assertFalse(intake.clear_vehicle_access({"motor_vehicle":"yes","access":"private"}))
        self.assertFalse(intake.clear_vehicle_access({"motorcar":"yes","vehicle:conditional":"no @ sunset"}))

    def test_same_coordinate_unattested_evidence_rejected(self):
        src={"edition":"0"*64,"segment":(1,2),"ends":((1,9),(2,9)),
             "number":112,"number_parity":0,"side":1,"position":4}
        self.assertFalse(intake.qualifies(src,src))
        proof={**src,"civic_record_sha256":"1"*64,"approach_record_sha256":"2"*64,
               "independently_verified_current_civic_record":True,
               "independently_verified_vehicle_approach":True,"independently_verified_access":True}
        self.assertTrue(intake.qualifies(src,proof))
        self.assertFalse(intake.qualifies(src,{**proof,"side":0}))
        self.assertFalse(intake.qualifies(src,{**proof,"ends":src["ends"][::-1]}))
        self.assertFalse(intake.qualifies(src,{**proof,"edition":"3"*64}))
        self.assertFalse(intake.qualifies(src,{**proof,"approach_record_sha256":"1"*64}))

    def test_unique_structural_candidate_not_oem_or_civic_proof(self):
        addr={1:"blue orchard"}
        incident={8:{"blue orchard":{12}},11:{"blue orchard":{14}}}
        paths={3:((1,7,8),True)}
        q=intake.classify(addr,paths,set(),incident)
        self.assertEqual((q["one_structural_approach_candidate_addresses"],q["authored_real_s8"]),(1,0))
        self.assertEqual(intake.classify(addr,paths,{7},incident)["explicit_motor_access_pattern_addresses"],0)
        competing=dict(paths); competing[4]=((1,11),False)
        self.assertEqual(intake.classify(addr,competing,set(),incident)["one_structural_approach_candidate_addresses"],0)


if __name__=="__main__":
    unittest.main()
