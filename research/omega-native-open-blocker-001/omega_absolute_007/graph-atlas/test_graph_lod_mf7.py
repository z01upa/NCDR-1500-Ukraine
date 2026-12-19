from collections import Counter
from copy import deepcopy
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import graph_lod_mf7 as g
from graph_lod_verify_mf7 import (canonical_stroke,nearest_even,rectangle_strokes,verified_plan,verify)


def geom():
    # Entirely synthetic and small; distinct source IDs may occupy equal XY.
    E={
        (1,4,0):(1,2,(12500,12500),(12510,12510),"trunk",7),
        (1,4,1):(2,3,(12510,12510),(12520,12505),"trunk",7),
        (1,4,2):(3,4,(12520,12505),(12530,12504),"trunk",7),
        (2,6,0):(3,5,(12520,12505),(12521,12510),"secondary",8),
        (3,1,0):(6,7,(12530,12504),(12532,12504),"tertiary",9),
        (4,1,0):(7,8,(12532,12504),(12535,12504),"residential",10),
        (5,2,0):(9,10,(12500,12500),(12510,12510),"trunk",7),
    }
    d=Counter(i for s in E.values() for i in s[:2])
    return E,d,set()


class TestGraphLOD(unittest.TestCase):
    def test_01_topological_chain_stays_exact(self):
        inp=geom()
        doc,_=g.plan(*inp,g.DEFAULT_POLICY)
        row=[v for v in doc["layers"][3] if v["id"]=="1:4:0:2"][0]
        self.assertEqual(row["parts"],[((12500,12500),(12510,12510),(12520,12505))])

    def test_02_other_source_junction_breaks_even_if_hidden(self):
        # Secondary intersection disappears at L3, but the trunk chain still stops there.
        inp=geom()
        doc,stats=g.plan(*inp,g.DEFAULT_POLICY)
        self.assertIn("1:4:2:1",[r["id"] for r in doc["layers"][3]])
        self.assertNotIn("2:6:0:1",[r["id"] for r in doc["layers"][3]])
        self.assertGreater(stats["3"]["typed_chain_break_reasons"]["other_source_incidence"],0)

    def test_03_protected_node_terminates_a_chain(self):
        E,d,_=geom()
        doc,_=g.plan(E,d,{2},g.DEFAULT_POLICY)
        self.assertIn("1:4:0:1",[r["id"] for r in doc["layers"][3]])

    def test_04_rd_boundary_terminates_a_chain(self):
        E,d,p=geom()
        E[1,4,1]=E[1,4,1][:-1]+(20,)
        doc,_=g.plan(E,d,p,g.DEFAULT_POLICY)
        self.assertIn("1:4:0:1",[r["id"] for r in doc["layers"][3]])

    def test_05_same_coordinate_does_not_join_ids(self):
        inp=geom()
        doc,_=g.plan(*inp,g.DEFAULT_POLICY)
        self.assertIn("3:1:0:1",[r["id"] for r in doc["layers"][1]])

    def test_06_class_membership_is_nested_and_l0_graph(self):
        inp=geom()
        doc,st=g.plan(*inp,g.DEFAULT_POLICY)
        self.assertFalse(doc["layers"][0])
        self.assertEqual([st[str(l)]["source_occurrences"] for l in (1,2,3)],[6,5,4])

    def test_07_unknown_class_requires_policy_review(self):
        E,d,p=geom()
        E[1,4,0]=E[1,4,0][:4]+("private_lab_unsupported",7)
        with self.assertRaisesRegex(ValueError,"class not covered"):
            g.plan(E,d,p,g.DEFAULT_POLICY)

    def test_08_disallowed_mask_rejected(self):
        p=deepcopy(g.DEFAULT_POLICY)
        p["style_by_level"][2][1]=15
        with self.assertRaisesRegex(ValueError,"outside"):
            g.check_policy(p)

    def test_09_no_silent_scale_promotion(self):
        shown=g.palette_visibility(g.KEYS,g.DEFAULT_POLICY["style_by_level"])
        self.assertEqual([len(r["visible_scale_keys"]) for r in shown],[3,2,2])
        self.assertEqual(shown[2]["visible_scale_keys"],[50000,100000])

    def test_10_independent_exact_corner_traversal(self):
        rows,cnt,_=rectangle_strokes((0,0,6,6,3,3),((1,1),(17,17)))
        self.assertEqual(rows,((0,((1,1),(6,6))),(4,((6,6),(12,12))),(8,((12,12),(17,17)))))
        self.assertEqual(cnt,0)

    def test_11_seam_aligned_line_single_east_owner(self):
        rows,cnt,seams=rectangle_strokes((0,0,6,6,3,3),((6,1),(6,17)))
        self.assertEqual([k for k,_ in rows],[1,4,7])
        self.assertEqual((cnt,seams),(0,3))

    def test_12_reversed_order_keeps_cut_coordinate(self):
        G=(0,0,6,6,3,3); A=((3,1),(16,17))
        f,_,_=rectangle_strokes(G,A)
        b,_,_=rectangle_strokes(G,A[::-1])
        self.assertEqual(b,tuple((o,q[::-1]) for o,q in f[::-1]))

    def test_13_point_only_rounded_interval_not_invented(self):
        got,count,_=rectangle_strokes((0,0,5,5,4,4),((1,0),(12,13)))
        self.assertGreater(count,0)
        self.assertTrue(all(len(x)>1 for _,x in got))
        self.assertEqual(got[0][1][0],(1,0))
        self.assertEqual(got[-1][1][-1],(12,13))

    def test_14_backtracking_is_not_reduced(self):
        a=((0,0),(2,2),(1,1))
        self.assertEqual(canonical_stroke(a),a)

    def test_15_negative_rounding_ties(self):
        from fractions import Fraction
        a=[Fraction(-5,2),Fraction(-3,2),Fraction(-1,2),Fraction(1,2),Fraction(3,2)]
        self.assertEqual(list(map(nearest_even,a)),[-2,-2,0,0,2])

    def test_16_canonical_input_order_not_mapping_structure(self):
        E,d,p=geom()
        self.assertEqual(g.plan(E,d,p,g.DEFAULT_POLICY),g.plan(dict(reversed(list(E.items()))),d,p,g.DEFAULT_POLICY))

    def test_17_input_source_keys_cannot_be_relabelled(self):
        E,d,p=geom()
        doc,_=g.plan(E,d,p,g.DEFAULT_POLICY)
        doc["layers"][3][0]["id"]="1:40:0:2"
        with self.assertRaisesRegex(ValueError,"duplicated source occurrence"):
            verified_plan(doc,E,d,p,g.DEFAULT_POLICY)

    def test_18_chain_may_not_cross_protected_original_node(self):
        E,d,p=geom()
        doc,_=g.plan(E,d,p,g.DEFAULT_POLICY)
        with self.assertRaisesRegex(ValueError,"protected junction"):
            verified_plan(doc,E,d,{2},g.DEFAULT_POLICY)

    def test_19_unlicensed_synthetic_connector_rejected_by_oracle(self):
        E,d,p=geom()
        doc,_=g.plan(E,d,p,g.DEFAULT_POLICY)
        doc["layers"][3][0]["parts"]=[((12500,12500),(12520,12505))]
        with self.assertRaisesRegex(ValueError,"exact ordered geometry"):
            verified_plan(doc,E,d,p,g.DEFAULT_POLICY)

    def test_20_hidden_source_edge_cannot_leak_to_coarse_level(self):
        E,d,p=geom()
        doc,_=g.plan(E,d,p,g.DEFAULT_POLICY)
        extra=deepcopy([x for x in doc["layers"][1] if x["id"]=="3:1:0:1"][0])
        extra["mask"]=3
        doc["layers"][3].append(extra)
        with self.assertRaisesRegex(ValueError,"duplicated source occurrence"):
            verified_plan(doc,E,d,p,g.DEFAULT_POLICY)

    def test_21_omitted_noncollinear_edge_rejected_by_oracle(self):
        E,d,p=geom()
        doc,_=g.plan(E,d,p,g.DEFAULT_POLICY)
        del doc["layers"][3][0]
        with self.assertRaisesRegex(ValueError,"missing source-class coverage"):
            verified_plan(doc,E,d,p,g.DEFAULT_POLICY)

    def test_22_wrong_fea_even_when_independently_structural_is_rejected(self):
        repo=Path(os.environ.get("MF007_REPO","."))
        self.assertTrue((repo/g.STAGE).exists(),"set MF007_REPO for pinned binary tests")
        codec=g.frozen_module(repo,"omega_absolute_006/fea_tiles_mf6.py")
        wire=g.frozen_module(repo,"omega_absolute_006/fea_verify_mf6.py")
        E,d,p=geom()
        doc,_=g.plan(E,d,p,g.DEFAULT_POLICY)
        golden,_=codec.build(repo,doc)
        self.assertTrue(verify(golden,doc,E,d,p,g.DEFAULT_POLICY,wire.verify)
                        ["canonical_directed_stroke_multiplicity_exact"])
        wrong=deepcopy(doc)
        wrong["layers"][3].pop()
        bad,_=codec.build(repo,wrong)
        wire.verify(bad)
        with self.assertRaisesRegex(ValueError,"decoded FEA"):
            verify(bad,doc,E,d,p,g.DEFAULT_POLICY,wire.verify)

    def test_23_same_geometry_retains_two_provenanced_strokes(self):
        E,d,p=geom()
        # Force two distinct typed source occasions to same geometric stroke.
        p={2}
        doc,_=g.plan(E,d,p,g.DEFAULT_POLICY)
        count,_=verified_plan(doc,E,d,p,g.DEFAULT_POLICY)
        self.assertEqual(sorted([v for k,v in count.items() if k[0]==3 and v>1]),[2])

    def test_24_wrong_topological_continuity_from_coordinate_pair_rejected(self):
        E,d,p=geom()
        doc,_=g.plan(E,d,p,g.DEFAULT_POLICY)
        E[1,4,1]=(999,*E[1,4,1][1:])
        with self.assertRaisesRegex(ValueError,"protected junction"):
            verified_plan(doc,E,d,p,g.DEFAULT_POLICY)

    def test_25_feature_line_must_be_in_grid(self):
        with self.assertRaisesRegex(ValueError,"escapes"):
            rectangle_strokes((0,0,8,8,1,1),((0,0),(8,8)))

    def test_26_clipper_strictly_positive_span_no_touch_record(self):
        rows,_,_=rectangle_strokes((0,0,6,6,3,3),((1,6),(6,6)))
        self.assertEqual([x[0] for x in rows],[3])

    def test_27_full_graph_does_not_need_all_roads_in_all_levels(self):
        E,d,p=geom()
        cfg=deepcopy(g.DEFAULT_POLICY)
        cfg["coarsest_visible_level"]["tertiary"]=3
        original,_=g.plan(E,d,p,g.DEFAULT_POLICY)
        sample,_=g.plan(E,d,p,cfg)
        self.assertFalse(sample["layers"][0])
        self.assertGreater(len(sample["layers"][3]),len(original["layers"][3]))


if __name__=="__main__":
    unittest.main()
