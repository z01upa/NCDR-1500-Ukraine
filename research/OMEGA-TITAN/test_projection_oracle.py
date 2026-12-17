from dataclasses import replace
from fractions import Fraction as Q
from pathlib import Path
import unittest
import os

from projection_oracle import (Leg, Road, Reject, archived, carry, expected, geometry,
   matrix, pos, STABLE_MAP)

BASE = Path(os.environ.get("OMEGA_BASE","/workspace/shared/omega-genesis-git"))

class Cases(unittest.TestCase):
    def test_matrix_new_scope_and_expected_counterexamples(self):
        x=matrix(); cases={r["case"]:r for r in x["cases"]}
        self.assertEqual(len(cases),21)
        self.assertEqual(sum(c["observed"]=="PASS" for c in cases.values()),5)
        self.assertTrue(all(c["observed"]==c["expected"] for c in cases.values()))
        forward=cases["exact_two_edges_forward"]["route_output"]
        changed=cases["both_projections_change_but_clipped_total_cancels"]["route_output"]
        self.assertNotEqual(forward.legs,changed.legs)
        self.assertEqual(forward.length_mm,changed.length_mm)

    def test_non_midpoint_offset_distance_and_storage_orientation(self):
        a=Road(3,(5,-9),(-5,21),30000,1,2)
        a2=Road(3,a.b,a.a,a.mm,2,1)
        t,xy,side=geometry(a,(2,0))
        t2,xy2,side2=geometry(a2,(2,0))
        self.assertEqual((t,t2,xy,xy2,side,side2),(Q(3,10), Q(7,10),(Q(2),Q(0)),(Q(2),Q(0)),0,0))

    def test_rational_offsets_do_not_use_float_equality(self):
        road=Road(7,(0,0),(3,0),3,1,2)
        a=pos(road,"START",Q(1,3))
        with self.assertRaisesRegex(Reject,"NOT_INTERIOR"):
            carry(a,replace(a,offset=1/3),{7:road})

    def test_both_sides_require_identity_not_just_coordinate_agreement(self):
        x=matrix()
        c=next(c for c in x["cases"] if c["case"]=="coincident_vertices_with_different_node_identity")
        self.assertEqual(c["observed"],"DISCONNECTED_TOPOLOGY")

    def test_boundary_orientation_contract_differs_from_lateral_sign(self):
        x=matrix()
        a,b=x["lateral_separation"].values()
        self.assertEqual(a[:2],b[:2])
        self.assertEqual((a[-1],b[-1]),(1,-1))
        self.assertEqual(x["rounding_counterexample"]["rounded_xy"],[30,0])

    def test_archived_baseline_crosschecks_actual_loss_and_binds_digest(self):
        raw=(BASE/"evidence/omega-convergence/transport/NATIVE_EDGE_CARRIER.json").read_bytes()
        r=archived(raw)
        self.assertEqual(r["physical_edge_keys"],[4,4098])
        self.assertEqual((r["changed_controller_ingress_xy_count"],r["identical_native_rows"]),(0,10))
        with self.assertRaisesRegex(Reject,"ARCHIVED_RECEIPT_HASH_CHANGED"):
            archived(raw+b" ")

if __name__=="__main__":
    unittest.main()
