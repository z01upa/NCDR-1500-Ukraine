import copy
from pathlib import Path
import struct
import unittest

import author_seam_015 as a

# Independent R=760 ft for the seam (check both copies, do not infer direction).
class MetricAndScope:
    CLASSES = {(4,0),(5,3),(7,1)}
    token = staticmethod(lambda s: type(s) is str and s.isascii() and s.replace("_","").isalnum())
    metric = staticmethod(lambda x,y: 760 if y[0]==502320 else 400)


class TestAuthorSeam(unittest.TestCase):
    def setUp(self):
        self.src=a.fixture()
        self.graph=a.parse_model(self.src,MetricAndScope)
        self.data,self.pages,self.binding=a.compile_layout(self.graph,0)
        self.blue,self.red=self.binding["reciprocals"]

    def test_signed_far_same_xy_is_not_identity(self):
        a_page=self.pages["A"]
        u,v=(a_page.end(r["A"]["edge"],1)[2] for r in (self.blue,self.red))
        self.assertEqual(u[:2],v[:2])
        self.assertEqual((u[2],v[2]),(-3,-2))
        self.assertEqual([r["xy_only_matching_candidates"] for r in (self.blue,self.red)],[2,2])

    def test_recipient_owner_unique_both_directions(self):
        self.assertEqual(a.reciprocal(self.pages["A"],self.pages["B"]),{1:3,2:0})
        self.assertEqual(a.reciprocal(self.pages["B"],self.pages["A"]),{3:1,0:2})
        self.assertEqual(a.lookup(self.binding,self.pages,"A",1,0,(502320,806009,-3)),self.blue["B"])
        self.assertEqual(a.lookup(self.binding,self.pages,"B",3,1,(502110,806003,-1)),self.blue["A"])

    def test_reverse_signed_tag_not_unsigned_byte(self):
        with self.assertRaisesRegex(ValueError,"wrong signed far"):
            a.lookup(self.binding,self.pages,"A",1,0,(502320,806009,253))

    def test_same_xy_wrong_owner_refused(self):
        with self.assertRaisesRegex(ValueError,"wrong signed far"):
            a.lookup(self.binding,self.pages,"A",1,0,(502320,806009,-2))

    def test_missing_revision_refused_even_if_graph_matches(self):
        _,p2,b2=a.compile_layout(self.graph,1)
        self.assertEqual(self.binding["graph_sha256"],b2["graph_sha256"])
        self.assertNotEqual(self.binding["page_sha256"],b2["page_sha256"])
        with self.assertRaisesRegex(ValueError,"stale"):
            a.lookup(self.binding,p2,"A",1,0,(502320,806009,-3))

    def test_wrong_peer_ordinal_under_valid_page_hashes(self):
        forged=copy.deepcopy(self.binding)
        forged["reciprocals"][0]["B"]["edge"]=0
        with self.assertRaisesRegex(ValueError,"exact wire role"):
            a.lookup(forged,self.pages,"A",1,0,(502320,806009,-3))

    def test_typed_direction_and_side_matter(self):
        with self.assertRaisesRegex(ValueError,"not a reciprocal"):
            a.lookup(self.binding,self.pages,"A",1,1,(502320,806009,-3))
        with self.assertRaisesRegex(ValueError,"wrong typed source"):
            a.lookup(self.binding,self.pages,"A",True,0,(502320,806009,-3))

    def test_malformed_foreign_mask_not_routable(self):
        p=self.pages["A"].raw
        at=a.DIR.unpack_from(p)[10]+14+5
        bad=p[:at]+b"\x00"+p[at+1:]
        with self.assertRaisesRegex(ValueError,"foreign placeholder"):
            a.read_body(bad)

    def test_s4_mask_changes_are_twice_monotone(self):
        _,q,_=a.compile_layout(self.graph,0,restricted=False)
        for part in a.PARTS:
            d=[(i,x,y) for i,(x,y) in enumerate(zip(q[part].raw,self.pages[part].raw)) if x!=y]
            self.assertEqual(len(d),1)
            i,x,y=d[0]
            self.assertIn((i-a.DIR.unpack_from(q[part].raw)[10])%14,(4,5))
            self.assertEqual((x|y,(x^y).bit_count()),(y,1))

    def test_nonfixture_schema_and_existing_unknown_scope_fail(self):
        src=copy.deepcopy(self.src)
        src["scope"]="REAL"
        with self.assertRaisesRegex(ValueError,"fictional"):
            a.parse_model(src,MetricAndScope)
        src=copy.deepcopy(self.src)
        src["local_exclusions"][0][-1]="BLUE_GO"
        with self.assertRaisesRegex(ValueError,"exact local arms"):
            a.parse_model(src,MetricAndScope)

    def test_class_and_metric_mismatch_are_independent_refusals(self):
        _,p2,_=a.compile_layout(self.graph,1)
        cases=a.negatives(self.graph,self.data,self.pages,self.binding,p2)
        self.assertEqual(cases["reciprocal_metric_mismatch"],cases["reciprocal_class_mismatch"])
        self.assertEqual(len(cases),5)


if __name__=="__main__":
    unittest.main()
