"""New unit tests; two exact-container and stock executions use the replay CLI."""
from dataclasses import replace
import json
from pathlib import Path
import random
import struct
import unittest
from unittest.mock import patch

import fictional_route_018 as r
import route_result_contract_018 as c

REVISION,EDITION,CONTAINER = ("a"*64,"b"*64,"c"*64)
VA,VJ,VU,VK,VX,VY=(r.Vertex(n,(i,0,0),i) for i,n in enumerate(("A","J","U","K","X","Y")))


def arc(edge,a,b,size,key,side=0):
    return r.Arc(edge,side,a,b,size,key,None,0)


E=arc("ENTRY",VX,VA,10,101)
SHORT=arc("SHORT",VA,VJ,1,102)
B0=arc("B0",VA,VU,2,103)
B1=arc("B1",VU,VJ,2,104)
MERGE=arc("MERGE",VJ,VK,1,105)
G=arc("GOAL",VK,VY,10,106)
GRAPH=(E,SHORT,B0,B1,MERGE,G)


def anchor(edge,pos,claim="PIN",side=0):
    return r.Anchor(claim,edge.edge,side,100+side,edge.rd,edge.s5,pos,edge.length,(pos,0),REVISION,EDITION)


S,T=anchor(E,5,"SOURCE"),anchor(G,5,"TARGET")


def model(arcs=GRAPH, anchors=(S,T), policy=r.Policy()):
    return r.Model(arcs,anchors,policy,REVISION,EDITION,CONTAINER)


def names(rows):
    return tuple(x.arc.edge for x in rows)


class Bounds(unittest.TestCase):
    def test_multisuffix_required_even_when_incoming_edge_matches(self):
        policy=r.Policy(held_history=frozenset({("SHORT","MERGE","GOAL")}))
        status,steps=r.compare_anchors(model(policy=policy),S,T)
        self.assertEqual(status,"FICTIONAL_METRIC_WITNESS")
        self.assertEqual(names(steps),("ENTRY","B0","B1","MERGE","GOAL"))
        self.assertEqual(sum(q.units for q in steps),15)
        self.assertEqual(names(r.compare_anchors(model(),S,T)[1]),("ENTRY","SHORT","MERGE","GOAL"))

    def test_only_held_path_is_not_output(self):
        policy=r.Policy(held_history=frozenset({("SHORT","MERGE","GOAL")}))
        self.assertEqual(r.compare_anchors(model((E,SHORT,MERGE,G),policy=policy),S,T),
                         ("HELD_RULE_EXCLUDES_WITNESS",None))

    def test_unmapped_source_holds_every_path_and_coincident_position(self):
        policy=r.Policy(held_all=(("relation",11,1),))
        for dest in (S,T):
            self.assertEqual(r.compare_anchors(model(policy=policy),S,dest),
                             ("HELD_UNMAPPED_SOURCE_RULE",None))

    def test_topologically_missing_route_not_conflated_with_hold(self):
        self.assertEqual(r.compare_anchors(model(),T,S),
                         ("NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN",None))

    def test_supported_turn_is_never_relaxed_to_positive(self):
        denial=r.Policy(turns=frozenset({("A","ENTRY","SHORT")}))
        self.assertEqual(r.compare_anchors(model((E,SHORT,MERGE,G),policy=denial),S,T),
                         ("NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN",None))

    def test_supported_direction_policy_independent_of_s8_frontage(self):
        other=replace(S,claim="ANOTHER_FRONTAGE",side=1,number=101)
        m=model(anchors=(S,other,T))
        self.assertEqual(r.compare_anchors(m,S,T),r.compare_anchors(m,other,T))
        self.assertEqual(r.compare_anchors(m,S,other),("COINCIDENT_EXACT_S8_POSITION",()))

    def test_barrier_can_veto_partial_destination(self):
        policy=r.Policy(held_nodes=frozenset({"Y"}))
        self.assertEqual(r.compare_anchors(model(policy=policy),S,T),
                         ("HELD_RULE_EXCLUDES_WITNESS",None))

    def test_exact_edition_rejects_plausible_same_s5(self):
        with self.assertRaisesRegex(ValueError,"foreign exact"):
            r.compare_anchors(model(),S,replace(T,edition="e"*64))

    def test_wrong_number_same_xy_rejected(self):
        with self.assertRaisesRegex(ValueError,"exact read-back S8"):
            r.compare_anchors(model(),S,replace(T,number=220))

    def test_signed_xy_not_laundered_into_a_vertex(self):
        J_other=r.Vertex("JOTHER",(VJ.xyz[0],VJ.xyz[1],-3),7)
        m=model((E,SHORT,replace(MERGE,depart=J_other),G))
        self.assertEqual(r.compare_anchors(m,S,T),("NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN",None))

    def test_physical_vertex_alias_rejected(self):
        with self.assertRaisesRegex(ValueError,"one-to-one"):
            model((E,replace(SHORT,arrive=replace(VJ,xyz=VA.xyz)),MERGE,G))

    def test_interior_oneway_return_via_parallel_path(self):
        # OMEGA 017 allowed only direct same-edge comparison. Here a distinct
        # typed loop may return to the same edge without repeating any vertex.
        mid=arc("RETURN_1",VA,VU,3,110)
        back=arc("RETURN_2",VU,VX,4,111)
        high=anchor(E,9,"HIGH")
        low=anchor(E,2,"LOW")
        m=model((E,mid,back),(high,low))
        status,rows=r.compare_anchors(m,high,low)
        self.assertEqual(status,"FICTIONAL_METRIC_WITNESS")
        self.assertEqual(names(rows),("ENTRY","RETURN_1","RETURN_2","ENTRY"))
        self.assertEqual([q.units for q in rows],[1,3,4,2])
        self.assertEqual([q.units for q in r.compare_anchors(m,low,high)[1]],[7])

    def test_direct_oneway_reverse_without_loop_refused(self):
        s=anchor(E,9,"AFTER")
        t=anchor(E,2,"BEFORE")
        self.assertEqual(r.compare_anchors(model((E,),(s,t)),s,t),
                         ("NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN",None))

    def test_permutation_tie_resolves_logically_not_by_physical_key(self):
        s2=replace(SHORT,edge="ALT",s5=222)
        a=model((E,SHORT,s2,MERGE,G))
        b=model(tuple(reversed(a.arcs)))
        x,y=(r.compare_anchors(m,S,T) for m in (a,b))
        self.assertEqual(x,y)
        self.assertEqual(names(x[1])[1],"ALT")

    def test_an_immediate_reverse_never_permitted(self):
        forward=r.Piece(SHORT,*SHORT.bounds)
        reverse=replace(SHORT,side=1,depart=VJ,arrive=VA)
        backward=r.Piece(reverse,*reverse.bounds)
        m=model((E,SHORT,reverse,G))
        # An endpoint at same edge may not originate a reversal after launch
        # via a prev=S5/current=S5 shortcut; in this model no valid detour.
        self.assertEqual(backward.arc.edge,forward.arc.edge)
        self.assertEqual(r.compare_anchors(m,S,T),("NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN",None))

    def test_budget_never_converts_to_no_path_or_success(self):
        with patch.object(r,"MAX_STATES",1):
            with self.assertRaisesRegex(ValueError,"budget exhausted"):
                r.compare_anchors(model(),S,T)

    def test_deterministic_adversarial_small_graph_agreement(self):
        rng=random.Random(17218)
        verts=(VA,VJ,VU,VK)
        potential=[(a,b) for a in verts for b in verts if a!=b]
        for i in range(64):
            extra=tuple(arc("X"+str(j),a,b,rng.randint(1,9),300+j)
                        for j,(a,b) in enumerate(potential) if rng.getrandbits(1))
            m=model((E,G,*extra))
            with self.subTest(seed_case=i):
                self.assertEqual(r._priority_search(m,S,T),r._enumerating_oracle(m,S,T))

    def test_release_receipts_never_promote(self):
        doc=json.loads(Path(__file__).with_name("ROUTE-CONTRACT-018.json").read_bytes())
        self.assertEqual(doc["release"],r.NO_GO)
        self.assertFalse(doc["route_finalization_complete"])
        self.assertEqual(doc["gates_promoted"],[])
        self.assertEqual([x["raw_meeting_score"] for x in doc["exact_same_path_ranking_counterexample"]],[72,65,64])


    def test_named_shared_receipt_uses_actual_rebound_route_keys(self):
        doc=json.loads(Path(__file__).with_name("ROUTE-SHARED-018.json").read_bytes())
        a,b=(doc["layouts"][k] for k in ("A","B"))
        self.assertTrue(doc["foreign_edition_s8_rejected"])
        self.assertEqual(doc["typed_s5_owner_or_reciprocal_changed"],26)
        self.assertEqual(r.logical_projection(a),r.logical_projection(b))
        extra=doc["named_causal_control"]
        self.assertEqual(extra["expected_historical_metric"],4329)
        self.assertTrue(extra["unsupported_via_way_never_renders_route"])

    def test_named_bridge_reports_asymmetric_access_and_no_relaxation_output(self):
        doc=json.loads(Path(__file__).with_name("ROUTE-BRIDGE-018.json").read_bytes())
        q=doc["named_causal_control"]["independent_osm_xml_topology"]
        for o in q:
            self.assertEqual((o["forward_metric"],o["reverse_metric"]),(2335,1461))
            self.assertEqual(o["source_way_order_forward"],[101,102,104,105,106])
            self.assertTrue(o["excluded_candidate_never_written_as_route"])
        self.assertEqual(doc["typed_s5_owner_or_reciprocal_changed"],12)


class Detached(unittest.TestCase):
    def test_row_extent_flags_padding_and_metric(self):
        rec=bytearray(0x28)
        struct.pack_into("<I",rec,0x0c,1)
        struct.pack_into("<I",rec,0x20,72)
        row=c.ROW.pack(0x1001,0x31,b"~z",0x0400008f)
        window=c.read_local_window(bytes(rec),row)
        self.assertEqual((window.count,window.raw_meeting_score),(1,72))
        x,=window.rows
        self.assertEqual((x.local_wing_arm_slot,x.untouched_two_bytes,x.road_class,
                          x.stored_edge_length_scalar),(3,b"~z",4,143))

    def test_reject_unresolved_provider_sentinel(self):
        rec=bytearray(0x28)
        struct.pack_into("<I",rec,0x0c,1)
        with self.assertRaisesRegex(ValueError,"real provider"):
            c.read_local_window(bytes(rec),c.ROW.pack(0xfffffffe,0,b"~~",0))

    def test_reject_truncated_append_bytes(self):
        for data in (b"broken",b"x"*12,b"x"*36):
            with self.subTest(data=data),self.assertRaisesRegex(ValueError,"must equal observed count"):
                c.read_local_window(bytes(0x28),data)

    def test_short_scalar_has_empty_integer_buckets(self):
        self.assertEqual(c.endpoint_intervals(0,1,(123,1))[3],
                         ((0,0),None,None,None,None,None,(1,1)))
        self.assertEqual(c.endpoint_intervals(1,2,(2,123))[3],
                         ((0,0),None,None,(1,1),None,None,(2,2)))

    def test_formed_integer_intervals_against_forward_rule(self):
        for L in (1,2,3,4,5,6,7,11,12,33,136,507,1024,65535):
            for side in (0,1):
                for marker in (1,2):
                    pair = (1,L) if marker==1 else (L,1)
                    lane,length,flip,intervals=c.endpoint_intervals(side,marker,pair)
                    self.assertEqual(length,L)
                    self.assertEqual(flip,lane+side!=1)
                    expanded = sorted((p,k) for k,q in enumerate(intervals,1) if q is not None
                                     for p in range(q[0],q[1]+1))
                    reference = [(p,1+(12*((L-p) if flip else p)+L)//(2*L)) for p in range(L+1)]
                    self.assertEqual(expanded,reference)

    def test_half_step_mirror_fields_not_naive_complement(self):
        for p in (34,102):
            d=c.endpoint_bucket(0,1,(1,136),p)[-1]
            m=c.endpoint_bucket(1,1,(1,136),p)[-1]
            self.assertEqual(d+m,9)
            self.assertNotEqual(m,8-d)
        for p in (33,35,101,103):
            self.assertEqual(sum(c.endpoint_bucket(side,1,(1,136),p)[-1] for side in (0,1)),8)

    def test_two_lanes_validate_against_selected_halfword(self):
        self.assertEqual(c.endpoint_bucket(1,2,(24,60),16),(0,24,16,5))
        self.assertEqual(c.endpoint_bucket(0,1,(24,60),16),(1,60,16,3))
        with self.assertRaisesRegex(ValueError,"outside selected"):
            c.endpoint_bucket(1,2,(24,60),30)

    def test_pinned_near_end_receipt_count_not_final_cost(self):
        doc=json.loads(Path(__file__).with_name("NAV-NEAR-END-018.json").read_bytes())
        self.assertEqual(len(doc["controls"]),8)
        self.assertTrue(all(not doc[k] for k in ("native_route_finalization",
                         "provider_prerequisite_called","native_route_calculation","final_native_cost")))
        for x in doc["controls"]:
            self.assertEqual(sum(x["retained_row_sizes_per_wing"]),x["physically_distinct_edges"]+1)
            self.assertEqual(x["observed_raw_score_after_detached_rows"],x["observed_raw_goal_score"])


if __name__=="__main__":
    unittest.main()
