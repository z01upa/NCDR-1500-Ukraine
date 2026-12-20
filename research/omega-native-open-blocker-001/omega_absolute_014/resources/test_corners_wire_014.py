import copy
import json
import os
from pathlib import Path
import unittest

import corners_wire_014 as c

REPO=Path(os.environ["OMEGA014_REPO"]) if "OMEGA014_REPO" in os.environ else c.s.HERE.parents[3]


class ExplicitCorners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc=c.fixture()
        a,l=c.s.frozen(REPO)
        cls.pages,cls.keys=c.local_pages(cls.doc,a,l)

    def test_fictional_defaults_create_bodies_not_resources(self):
        _,art,report=c.execute(REPO,None)
        r=json.loads(report)
        self.assertEqual(set(art),{"IOF.EXPLICIT.body","IL.DIRECTED.body"})
        self.assertEqual(len(art["IOF.EXPLICIT.body"]),24)
        self.assertTrue(r["outputs_are_bodies_without_OEM_header"])
        self.assertEqual((r["real_resources_emitted"],r["accepted_gates"]), (0,[]))
        self.assertFalse(r["implicit_mode"])

    def test_input_order_and_direction_preserved(self):
        io,il,want=c.compile_bodies(self.doc,self.pages,self.keys)
        got=c.read_bodies(io,il,4)
        self.assertEqual(got,want)
        self.assertEqual([x[0] for x in got[0]],[2,1])
        self.assertNotIn(0,[x[0] for x in got[2]])
        self.assertEqual(got[0][1][1],self.keys["station"])
        self.assertEqual(got[1][1][1],self.keys["canal"])

    def test_geometrically_available_alternate_still_refused(self):
        self.assertEqual(c.supports(self.pages,self.keys["canal"]), {0,1,2,3})
        self.assertEqual(c.supports(self.pages,self.keys["station"]), {0,1,2,3})
        x=copy.deepcopy(self.doc)
        x["decisions"][0]["targets"][0][1]="station"
        with self.assertRaisesRegex(ValueError,"no exact directional"):
            c.compile_bodies(x,self.pages,self.keys)

    def test_missing_owner_mode_never_synthesizes_implicit_hint(self):
        x=copy.deepcopy(self.doc)
        x["decisions"].pop()
        with self.assertRaisesRegex(ValueError,"incomplete owner"):
            c.compile_bodies(x,self.pages,self.keys)

    def test_same_pair_symmetrization_not_civic_evidence(self):
        x=copy.deepcopy(self.doc)
        x["decisions"][2]["targets"][0]=[0,"canal","m02","000000"]
        with self.assertRaisesRegex(ValueError,"no exact directional"):
            c.compile_bodies(x,self.pages,self.keys)

    def test_physical_head_ordinal_not_an_edge_index(self):
        self.assertEqual(c.supports(self.pages,self.keys["canal"]),{0,1,2,3})
        self.assertEqual(len(c.supports(self.pages,self.keys["canal"]-2)),1)

    def test_wrong_opaque_bytes_no_inference(self):
        x=copy.deepcopy(self.doc)
        x["decisions"][0]["targets"][0][-1]="010000"
        with self.assertRaisesRegex(ValueError,"unproved opaque bytes"):
            c.compile_bodies(x,self.pages,self.keys)

    def test_independent_body_reader_refuses_body_relative_pointer(self):
        io,il,_=c.compile_bodies(self.doc,self.pages,self.keys)
        wrong=b"\0\0\0\0"+io[4:]
        with self.assertRaisesRegex(ValueError,"bad logical IL pointer"):
            c.read_bodies(wrong,il,4)

    def test_independent_full_span_no_truncated_final_row(self):
        io,il,_=c.compile_bodies(self.doc,self.pages,self.keys)
        with self.assertRaisesRegex(ValueError,"IL name"):
            c.read_bodies(io,il[:-1],4)

    def test_preserve_45byte_label_clipping_as_bytes(self):
        io,il,_=c.compile_bodies(self.doc,self.pages,self.keys)
        got=c.read_bodies(io,il,4)
        labels=[lab for rows in got.values() for t,_,lab in rows if t==3]
        self.assertEqual(labels,[b"DIRECTORY NAME LONG ENOUGH TO CHECK BYTE CLIP"]*2)
        self.assertTrue(all(len(b)==45 for b in labels))
