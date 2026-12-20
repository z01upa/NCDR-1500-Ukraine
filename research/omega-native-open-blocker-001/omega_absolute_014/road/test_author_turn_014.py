import copy
import json
from pathlib import Path
import tempfile
import unittest

from author_turn_014 import (
    EXPECTED_PAIRS, bind_plan, body_baseline, compile_graph, edit, load_fixture,
    materialize, metric, readback, sha, via_history_control, wire_json,
)


class AuthorTurnTests(unittest.TestCase):
    def setUp(self):
        self.src = load_fixture()
        self.graph = compile_graph(self.src)
        self.a = body_baseline(self.graph, "A")
        self.b = body_baseline(self.graph, "B")
        self.plan_a = bind_plan(self.graph, "A", self.a)
        self.plan_b = bind_plan(self.graph, "B", self.b)
        self.qa = edit(self.graph, "A", self.a, self.plan_a)
        self.qb = edit(self.graph, "B", self.b, self.plan_b)

    def reject(self, message):
        return self.assertRaisesRegex(ValueError, message)

    def test_exact_independent_named_oracle(self):
        self.assertEqual(self.graph.pairs, EXPECTED_PAIRS)
        self.assertNotIn(("LOW", "E", "W"), self.graph.pairs)
        self.assertNotIn(("LOW", "N", "W"), self.graph.pairs)

    def test_both_orders_encode_same_relations_with_different_bytes(self):
        ao = readback(self.graph, "A", self.qa, self.a, EXPECTED_PAIRS)
        bo = readback(self.graph, "B", self.qb, self.b, EXPECTED_PAIRS)
        self.assertEqual(ao, bo)
        self.assertNotEqual(self.plan_a.changes, self.plan_b.changes)
        self.assertNotEqual(sha(self.qa), sha(self.qb))
        self.assertEqual(len(ao), 16+3)

    def test_clear_bit_cannot_apply_even_with_matching_baseline_sha(self):
        old_plan = self.plan_a
        forged = type(old_plan)("A", old_plan.baseline_sha256, ((0, self.a[0], 0),))
        with self.reject("non-authorized"):
            edit(self.graph, "A", self.a, forged)

    def test_stale_plan_refused_before_output(self):
        with self.reject("stale ordering"):
            edit(self.graph, "B", self.b, self.plan_a)

    def test_graph_identity_not_just_xy(self):
        self.assertEqual(self.graph.coords["LOW"][:2], self.graph.coords["UPPER"][:2])
        self.assertNotEqual(self.graph.coords["LOW"], self.graph.coords["UPPER"])
        self.src["relations"][0]["head"] = "UPPER"
        with self.reject("role is not incident"):
            compile_graph(self.src)

    def test_signed_role_fields_not_collapsed(self):
        self.assertEqual(self.graph.coords["NORTH_A"][:2], self.graph.coords["NORTH_B"][:2])
        self.assertNotEqual(self.graph.coords["NORTH_A"][-1], self.graph.coords["NORTH_B"][-1])
        self.src["nodes"][5][-1] = -3
        with self.reject("ambiguous complete"):
            compile_graph(self.src)

    def test_wrong_s5_side(self):
        self.src["relations"][0]["incoming"][1] = 0
        with self.reject("role is not incident"):
            compile_graph(self.src)

    def test_boolean_not_side(self):
        self.src["relations"][0]["incoming"][1] = True
        with self.reject("role is not incident"):
            compile_graph(self.src)

    def test_same_head_duplicate_slot_refused(self):
        self.src["layout_b"]["LOW"] = ["E", "E", "N", "R"]
        with self.reject("layout loses"):
            compile_graph(self.src)

    def test_non_incident_s4_reorder_refused(self):
        self.src["layout_b"]["LOW"] = ["E", "V", "N", "R"]
        with self.reject("layout loses"):
            compile_graph(self.src)

    def test_no_law_or_unmeasured_scope(self):
        self.src["scope"] = "H26"
        with self.reject("real graphs"):
            compile_graph(self.src)

    def test_nonmotor_or_conditional_scope_refused(self):
        self.src["relations"][0]["scope"] = "EXCEPT_BICYCLES"
        with self.reject("unsupported relation history"):
            compile_graph(self.src)

    def test_oneway_barrier_and_via_way_not_silently_dropped(self):
        for kind in ("oneway", "barrier", "access", "via_way"):
            with self.subTest(kind=kind):
                self.src["relations"][0]["kind"] = kind
                with self.reject("unsupported relation history"):
                    compile_graph(self.src)

    def test_via_way_histories_collide_in_local_pair(self):
        out = via_history_control(self.graph)
        self.assertNotEqual(out["scoped_via_history"],out["same_local_pair_different_history"])
        self.assertEqual(out["scoped_via_history"][-2:],out["same_local_pair_different_history"][-2:])
        self.assertTrue(out["no_local_pair_edit_emitted"])

    def test_conflict_does_not_allow_only_exit(self):
        no = copy.deepcopy(self.src["relations"][1])
        no.update(id="K3",kind="no_turn")
        self.src["relations"].append(no)
        with self.reject("selected only-turn"):
            compile_graph(self.src)

    def test_different_only_exit_conflicts(self):
        only = copy.deepcopy(self.src["relations"][1])
        only.update(id="K3",outgoing=["N",1])
        self.src["relations"].append(only)
        with self.reject("conflicting only-turn"):
            compile_graph(self.src)

    def test_duplicate_id_refused(self):
        self.src["relations"].append(self.src["relations"][0])
        with self.reject("duplicate relation identity"):
            compile_graph(self.src)

    def test_multiple_sources_preserve_evidence_while_merging_bit(self):
        no = dict(self.src["relations"][0],id="K4")
        self.src["relations"].insert(0,no)
        aug=compile_graph(self.src)
        self.assertEqual(aug.pairs["LOW","W","N"],("K1","K4"))
        self.assertEqual(bind_plan(aug,"A",self.a),self.plan_a)

    def test_scope_clearing_marker_is_not_pair(self):
        rep=bytearray(self.qa)
        u = int.from_bytes(rep[20:22],"little")
        rep[u+1] ^= 1
        with self.reject("direction marker"):
            readback(self.graph,"A",bytes(rep),self.a,EXPECTED_PAIRS)

    def test_length_reversal_metric(self):
        for a,b,_,_,length in self.graph.edges.values():
            self.assertEqual(metric(self.graph.coords[b],self.graph.coords[a]),length)
            self.assertGreater(length,0)

    def test_reversed_storage_orientation_is_not_just_edge_name(self):
        self.src["edges"][2][1:3] = reversed(self.src["edges"][2][1:3])
        with self.reject("role is not incident"):
            compile_graph(self.src)
        self.src["relations"][0]["outgoing"] = ["N",0]
        new = compile_graph(self.src)
        rep = body_baseline(new,"A")
        self.assertNotEqual(self.a,rep)
        with self.reject("stale ordering"):
            edit(new,"A",rep,self.plan_a)

    def test_materialized_private_bytes_and_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"two"
            materialize(out,{"A":self.qa,"B":self.qb},{"NO_GO":True})
            self.assertEqual((out/"SYNTHETIC-TURN-A.NON_DRIVABLE.page").read_bytes(),self.qa)
            self.assertEqual(json.loads((out/"binding.json").read_bytes()),{"NO_GO":True})
            with self.assertRaises(FileExistsError):
                materialize(out,{"A":self.qb},{"NO_GO":False})
            self.assertEqual((out/"binding.json").read_bytes(),wire_json({"NO_GO":True}))


if __name__ == "__main__":
    unittest.main()
