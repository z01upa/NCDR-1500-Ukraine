"""Bounded control tests; actual stock and graph runs are separate replay commands."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import unittest

import native_route_endpoint_017 as n
import fictional_address_route_017 as r


def addr(claim,edge,offset,*,key,side=0,num=100,revision="A",edition="a"):
    return r.Address(claim,edge,0,side,num,offset,12,key,(offset,0),revision,edition)


def forward(edge,a,b,x,y,key):
    return r.Arc(edge,a,b,0,12,key,None,(x,0,0),(y,0,0))


ARCS=(forward("E","X","Y",0,1,111),forward("F","Y","Z",1,2,222),
      forward("G","Z","W",2,3,333))
EMPTY=r.Holds(frozenset(),frozenset(),frozenset(),frozenset())
PINS=dict(revision="A",edition="a")
START=addr("X","E",3,key=111)
END=addr("W","G",9,key=333)


class OrientationSpec(unittest.TestCase):
    def test_both_words_and_both_directions(self):
        self.assertEqual(n.endpoint_model(0,1,120,60,10),(1,60,10,2))
        self.assertEqual(n.endpoint_model(0,2,120,60,10),(0,120,110,7))
        self.assertEqual(n.endpoint_model(1,1,120,60,10),(1,60,50,6))
        self.assertEqual(n.endpoint_model(1,2,120,60,10),(0,120,10,2))

    def test_check_exterior_before_native(self):
        for args in ((0,1,121,12,13),(1,2,121,12,122),(0,1,121,15,-1)):
            with self.subTest(args=args),self.assertRaisesRegex(ValueError,"offset"):
                n.endpoint_model(*args)

    def test_numeric_types_and_zero_are_refused(self):
        for args in ((True,1,6,8,3),(1,True,6,8,3),(1,1,6,8,3.0),
                     (1,1,0,8,3),(1,1,6,65536,3),(1,3,6,8,3)):
            with self.subTest(args=args),self.assertRaises(ValueError):
                n.endpoint_model(*args)

    def test_asymmetric_pair_counterexample(self):
        self.assertEqual(n.endpoint_model(0,1,24,60,16),(1,60,16,3))
        self.assertEqual(n.endpoint_model(1,2,24,60,16),(0,24,16,5))

    def test_unrounded_reflection_at_actual_tie_shape(self):
        for p in (34,102):
            forward=n.endpoint_model(0,1,213,136,p)[3]
            reverse=n.endpoint_model(1,1,213,136,p)[3]
            self.assertEqual(forward+reverse,9)
            self.assertNotEqual(reverse,8-forward)
        for p in (33,35,101,103):
            self.assertEqual(n.endpoint_model(0,1,213,136,p)[3]+
                             n.endpoint_model(1,1,213,136,p)[3],8)

    def test_reflected_threshold_neighbours_per_fixture_size(self):
        for m in (507,213,163,110):
            t=n.thresholds(m)
            self.assertEqual(len(t),6)
            for q in t:
                self.assertEqual(n.endpoint_model(0,2,m,213,m-q)[3]-
                                 n.endpoint_model(0,2,m,213,m-q+1)[3],1)

    def test_guarded_receipt_pins(self):
        p=Path(__file__).with_name("NAV-ENDPOINT-FRONTIER-017.json")
        j=json.loads(p.read_bytes())
        self.assertEqual(j["prior_code_sha256"],n.OLD_HASH)
        self.assertEqual(j["schema"],n.SCHEMA)
        self.assertEqual(j["total_separate_numeric_cases"],240)
        self.assertTrue(all(a["row_writes_at_provider_cut"]==0 for a in j["single_wing_original_controls"]))
        self.assertTrue(all(a["empty_forward_native_call_returns_zero_without_rows"]
                            for a in j["single_wing_original_controls"]))
        self.assertFalse(j["route_finalization_complete"])


class PartialSearch(unittest.TestCase):
    def test_endpoint_clipping_not_full_distance(self):
        lens,rows=r.enumerate_route(ARCS,START,END,EMPTY,**PINS)
        self.assertEqual(lens,30)
        self.assertEqual([(x.arc.edge,x.first,x.last) for x in rows],[
                          ("E",3,12),("F",0,12),("G",0,9)])

    def test_same_point_different_door_side_is_zero_not_route_materialization(self):
        self.assertEqual(r.enumerate_route(ARCS,START,replace(START,claim="side1",number=101,side=1),EMPTY,**PINS),(0,()))

    def test_same_edge_positive_direction_direct_only(self):
        self.assertEqual(r.enumerate_route(ARCS,START,replace(START,offset=9),EMPTY,**PINS)[0],6)
        self.assertIsNone(r.enumerate_route(ARCS,START,replace(START,offset=1),EMPTY,**PINS))

    def test_missing_direction_refused(self):
        self.assertIsNone(r.enumerate_route(ARCS,END,START,EMPTY,**PINS))

    def test_held_history_checked_including_partial_edges(self):
        policy=replace(EMPTY,history=frozenset({("E","F","G")}))
        self.assertIsNone(r.enumerate_route(ARCS,START,END,policy,**PINS))

    def test_blocked_way_even_as_partial_start(self):
        policy=replace(EMPTY,blocked_ways=frozenset({"E"}))
        self.assertIsNone(r.enumerate_route(ARCS,START,END,policy,**PINS))

    def test_turn_policy_with_partial_end(self):
        policy=replace(EMPTY,turns=frozenset({("Z","F","G")}))
        self.assertIsNone(r.enumerate_route(ARCS,START,END,policy,**PINS))

    def test_exact_owner_even_for_same_street(self):
        with self.assertRaisesRegex(ValueError,"current local S8"):
            r.enumerate_route(ARCS,replace(START,owner_key=222),END,EMPTY,**PINS)

    def test_same_physical_number_is_not_same_layout(self):
        with self.assertRaisesRegex(ValueError,"exact endpoint revision"):
            r.enumerate_route(ARCS,START,replace(END,revision="B",edition="b"),EMPTY,**PINS)

    def test_names_do_not_override_typed_transition(self):
        with self.assertRaisesRegex(ValueError,"different typed"):
            r.enumerate_route((ARCS[0],replace(ARCS[1],typed_start=(1,0,-3)),ARCS[2]),
                              START,END,EMPTY,**PINS)

    def test_piece_quality(self):
        for first,last in ((3,3),(0,13),(6,1),(-1,7)):
            with self.subTest(first=first,last=last),self.assertRaises(ValueError):
                r.Piece(ARCS[0],first,last)

    def test_canonical_result_scope_and_member_digests(self):
        doc=json.loads(Path(__file__).with_name("FICTIONAL-ADDRESS-ROUTE-017.json").read_bytes())
        self.assertEqual(doc["release"],r.NO_GO)
        self.assertEqual(doc["gates_promoted"],[])
        self.assertTrue(doc["coincident_target_key_with_foreign_edition_rejected"])
        for q in doc["layouts"].values():
            self.assertEqual(q["independent_result_sha256"],sha256(r.canonical(
                {k:v for k,v in q.items() if k!="independent_result_sha256"})).hexdigest())
            self.assertEqual(q["logical_path"],list(r.ROUTE))
            self.assertEqual(q["total_clipped_stored_metric_units"],4329)
            self.assertEqual(q["sum_unclipped_stored_metric_units"],5735)


if __name__=="__main__":
    unittest.main()
