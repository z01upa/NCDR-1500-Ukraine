"""Independent producer/read-back/admission controls for disabled OMEGA 016 PDX."""
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import author_pdx_016 as a
import pdx_read_016 as read

R=Path(os.environ.get("OMEGA016_BASE","."))


class AuthorPDX(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.h=a.pinned_helpers(R)
        cls.pages,cls.doc=a.graph_fixture(R,*cls.h[:3])
        cls.plan=a.fixture(read.graph_edges(cls.pages),cls.doc)
        cls.p,cls.c,cls.common,cls.out,cls.oracle,cls.stamp=a.compile_plan(
            cls.h,cls.pages,a.GRAPH,*cls.plan)

    def compile(self,p=None,cs=None,sites=None):
        people,roads,xs,cats,bounds=self.plan
        return a.compile_plan(self.h,self.pages if p is None else p,a.GRAPH,people,roads,
                              xs if sites is None else sites,cats if cs is None else cs,bounds)

    def test_entire_wire_outputs_link_exact_sources(self):
        self.assertEqual(len(self.out["pages"]),3)
        self.assertEqual(self.out["rows"],(73,8))
        self.assertEqual(self.out["cities"],self.plan[0])
        self.assertEqual(len(self.out["edges"]),8)
        self.assertTrue(self.out["logical"].startswith(read.MARK))
        self.assertNotIn(b"SIEMENS",self.common)

    def test_whole_city_threshold_distinguishes_66_67_and_68(self):
        c,k=self.plan[3]
        deck=self.out["categories"][9102][4]
        self.assertEqual([x[0][1] for x in deck],[68,2])
        reduced=tuple(d for d in c.primary if d.site!="ASSAY-03-01")
        removed=next(d for d in c.primary if d.site=="ASSAY-03-01")
        mover=replace(c,primary=reduced,secondary=c.secondary+(removed,))
        result=self.compile(cs=(mover,k))[3]
        deck=result["categories"][9102][4]
        self.assertEqual([x[0][1] for x in deck],[67,2])
        self.assertEqual([q[3] for q in deck[0][1][-2:]], [1,3])
        self.assertEqual(result["rows"],(72,9))

    def test_distinct_catalogue_selector_cannot_be_collapsed(self):
        deck=self.out["categories"][9102]
        p=deck[4][0][1][0]
        s=deck[5][0][1][0]
        self.assertEqual(p[-1][:-4],s[-1][:-4])
        self.assertNotEqual(p[-1][-4:],s[-1][-4:])
        self.assertEqual(p[6:9],s[6:9])

    def test_explicit_secondary_only_record_and_stable_order(self):
        deck=self.out["categories"][9101]
        primary={row[0] for _,rs in deck[4] for row in rs}
        same_cell=deck[5][-1][1]
        self.assertEqual([r[0] for r in same_cell],["KIOSK BETA","KIOSK REGIONAL","KIOSK DELTA"])
        self.assertNotIn("KIOSK REGIONAL",primary)

    def test_mode1_separate_CTY_runs(self):
        d=self.out["categories"][9101][4]
        self.assertEqual([a[0] for a,_ in d],[0,3,5])
        self.assertTrue(all(t[1]==len(rs)==1 and t[0]==rs[0][3] for t,rs in d))

    def test_secondary_global_offsets_distinct_from_primary(self):
        tail=self.out["categories"][9101]
        p=tail[4][0][0][2]
        s=tail[5][0][0][2]
        self.assertGreater(p,0)
        self.assertGreater(s,0)
        self.assertNotEqual(p,s)
        self.assertGreater(p,s*10)

    def test_independent_structural_and_evidence_negatives(self):
        n=a.negatives(self.h,self.pages,self.plan,self.p,self.c,self.common,self.out,self.oracle)
        self.assertEqual(len(n),14)
        self.assertTrue(all(n.values()))

    def test_no_rd_from_a_different_physical_arm(self):
        xs=self.plan[2]
        with self.assertRaisesRegex(ValueError,"physical approach"):
            self.compile(sites=(replace(xs[0],rd=2),*xs[1:]))

    def test_out_of_range_city_and_s5_cannot_be_defaulted(self):
        xs=self.plan[2]
        with self.assertRaisesRegex(ValueError,"civic/road"):
            self.compile(sites=(replace(xs[0],city=6),*xs[1:]))
        with self.assertRaisesRegex(ValueError,"no such physical S5"):
            self.compile(sites=(replace(xs[0],s5=17),*xs[1:]))

    def test_independently_changed_source_decision_changes_fenced_revision(self):
        c,k=self.plan[3]
        d=replace(c.secondary[0],opaque3=3)
        altered=self.compile(cs=(replace(c,secondary=(d,*c.secondary[1:])),k))
        self.assertNotEqual(altered[5],self.stamp)
        self.assertNotEqual(altered[2],self.common)
        with self.assertRaisesRegex(ValueError,"nonmatching disabled CTY"):
            read.read(altered[0],self.c,altered[2],self.pages)

    def test_file_entry_point_private_no_second_write(self):
        with tempfile.TemporaryDirectory() as td:
            target=Path(td)/"try.NON_DRIVABLE.pdx"
            args=[sys.executable,"-B",a.__file__,"--repo",str(R),"--output",str(target)]
            x=subprocess.run(args,check=True,capture_output=True)
            report=json.loads(x.stdout)
            self.assertEqual(report["stock_readback"],{"state":"not_executed"})
            self.assertEqual(report["accepted_gates"],[])
            self.assertEqual(target.joinpath("PDX.NON_DRIVABLE.zip1").read_bytes(),self.p)
            refused=subprocess.run(args,capture_output=True)
            self.assertEqual((refused.returncode,refused.stdout),(2,b""))
            self.assertEqual(target.joinpath("RECEIPT.json").read_bytes(),x.stdout)

    def test_pinned_original_rejects_new_PDX_as_media(self):
        with tempfile.TemporaryDirectory() as td:
            target=Path(td)/"try.NON_DRIVABLE.pdx"
            media=Path(td)/"experimental-PDX"
            media.write_bytes(self.p)
            x=subprocess.run([sys.executable,"-B",a.__file__,"--repo",str(R),"--output",str(target),
                              "--original",str(media)],capture_output=True)
            self.assertEqual((x.returncode,x.stdout,target.exists()),(2,b"",False))
            self.assertTrue(b"bounded original image" in x.stderr)


if __name__=="__main__":
    unittest.main()
