"""Finite arithmetic, admissible tests, and frozen receipt contracts."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import fictional_route_control_016 as f
import native_goal_order_016 as a


class OriginalNumericContract(unittest.TestCase):
    def test_controls_share_endpoints_not_all_edges(self):
        a.verify_same_endpoint_domain()

    def test_moving_shared_edge_changes_raw_not_additive(self):
        costs=(23,4,6,10,10,2,7)
        self.assertEqual(a.overlap_oracle(costs,3),(62,10,72))
        self.assertEqual(a.overlap_oracle(costs,5),(62,2,64))

    def test_numeric_order_can_conflict_with_unique_path(self):
        first=a.overlap_oracle((23,4,6,10,10,2,7),3)
        second=a.overlap_oracle((23,4,6,10,10,2,3,5),5)
        self.assertLess(first[0],second[0])
        self.assertGreater(first[2],second[2])

    def test_outside_two_owned_wings_is_held(self):
        for i in [0,1,3,4,True]:
            with self.subTest(i=i), self.assertRaisesRegex(ValueError,"retain both"):
                a.overlap_oracle((1,1,1,1),i)

    def test_negative_and_bool_weights_held(self):
        for costs in [(-1,1,2,1),(1,True,1,1),(1,0,1,1)]:
            with self.subTest(costs=costs), self.assertRaisesRegex(ValueError,"numeric chain"):
                a.overlap_oracle(costs,2)

    def test_delta_only_changes_slot(self):
        x=((1,0x28,7),(2,0x10,9))
        y=((1,0x08,7),(2,0x30,9))
        self.assertEqual(a.row_delta(x,y),[[0,2,0],[1,1,3]])

    def test_delta_rejects_typed_key_or_metric_payload_changes(self):
        for y in [((3,0x28,7),),((1,0x28,8),)]:
            with self.subTest(y=y), self.assertRaisesRegex(ValueError,"ordered keys"):
                a.row_delta(((1,0x28,7),),y)

    def test_delta_rejects_other_flag_bits(self):
        with self.assertRaisesRegex(ValueError,"arm-ordinal"):
            a.row_delta(((1,0x2c,7),),((1,0x08,7),))

    def test_altered_dependency_is_not_executed(self):
        with TemporaryDirectory() as tmp:
            at=Path(tmp)/a.PARENT
            at.parent.mkdir(parents=True)
            at.write_text("raise RuntimeError('not a frozen input')\n")
            with self.assertRaisesRegex(ValueError,"exact OMEGA 015 route helper"):
                a.load_parent(Path(tmp))

    def test_actual_receipt_is_not_a_full_route(self):
        receipt=json.loads(Path(a.__file__).with_name("NAV-GOAL-ENCOUNTER-016.json").read_text())
        self.assertEqual(receipt["release"],a.NO_GO)
        self.assertFalse(receipt["route_calculation_live"])
        self.assertFalse(receipt["route_finalization_complete"])
        self.assertEqual(receipt["gates_promoted"],[])
        self.assertEqual(receipt["linked_original_code"]["provider_prerequisite_unexecuted_target"],"0x0101213c")


class FictionalComparator(unittest.TestCase):
    def setUp(self):
        self.arcs=tuple(f.Arc(*parts) for parts in [
            ("A","START","P",1,101),
            ("B","P","Q",1,102),
            ("C","Q","END",1,103),
            ("X","START","P",4,104),
            ("D","Q","P",1,105),
        ])

    def test_order_of_input_arcs_does_not_change_result(self):
        r=f.Rules()
        first=f.shortest(self.arcs,"START","END",r)
        self.assertEqual(first,f.shortest(tuple(reversed(self.arcs)),"START","END",r))
        self.assertEqual((first[0],[x.name for x in first[1]]),(3,["A","B","C"]))

    def test_via_history_not_same_as_pair(self):
        r=f.Rules(history=frozenset({("A","B","C")}))
        best=f.shortest(self.arcs,"START","END",r)
        self.assertEqual((best[0],[x.name for x in best[1]]),(6,["X","B","C"]))
        self.assertIsNone(f.shortest(self.arcs,"START","END",f.Rules(pair=frozenset({("Q","B","C")}))))

    def test_repeated_vertex_changes_with_history_control(self):
        r=f.Rules(history=frozenset({("A","B","C")}))
        subset=tuple(x for x in self.arcs if x.name!="X")
        self.assertIsNone(f.shortest(subset,"START","END",r))
        extended=f.shortest(subset,"START","END",r,vertex_simple=False)
        self.assertEqual([x.name for x in extended[1]],["A","B","D","B","C"])

    def test_hold_closed_way_and_node(self):
        self.assertIsNone(f.shortest(self.arcs,"START","END",f.Rules(node=frozenset({"Q"}))))
        self.assertIsNone(f.shortest(self.arcs,"START","END",f.Rules(way=frozenset({"C"}))))

    def test_does_not_guess_reverse_or_merge_typed_ends(self):
        self.assertIsNone(f.shortest(self.arcs,"END","START",f.Rules()))
        aliased=(f.Arc("FIRST","S","X:1",1,1),f.Arc("SECOND","X:2","T",1,2))
        self.assertIsNone(f.shortest(aliased,"S","T",f.Rules()))

    def test_duplicate_direction_is_held(self):
        with self.assertRaisesRegex(ValueError,"unique nonzero"):
            f.shortest(self.arcs+(self.arcs[0],),"START","END",f.Rules())


if __name__=="__main__":
    unittest.main()
