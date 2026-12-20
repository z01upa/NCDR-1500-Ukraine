import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from h26_source_gate_019 import audit,classify_candidates,shape


class GateTests(unittest.TestCase):
    def test_supported_narrow_relation_shapes(self):
        m=[("way",1001,"from"),("node",101,"via"),("way",1002,"to")]
        self.assertEqual(shape(dict(type="restriction",restriction="no_left_turn"),m),"point-prohibitory")
        self.assertEqual(shape(dict(type="restriction",restriction="only_right_turn"),m),"point-mandatory")
        self.assertEqual(shape(dict(type="restriction",restriction="no_u_turn"),m),"other-or-scoped")
        self.assertIsNone(shape(dict(type="route",route="bus"),m))

    def test_scope_and_order_are_not_ignored(self):
        m=[("way",1001,"from"),("node",101,"via"),("way",1002,"to")]
        k=dict(type="restriction",restriction="no_left_turn")
        self.assertEqual(shape({**k,"except":"bus"},m),"other-or-scoped")
        self.assertEqual(shape(k,m[::-1]),"other-or-scoped")

    def test_via_way_is_never_normalized_to_single_point(self):
        k=dict(type="restriction",restriction="no_left_turn")
        self.assertEqual(shape(k,[("way",1,"from"),("way",2,"via"),("way",3,"to")]),"ordered-via-way")
        rec=classify_candidates({"ordered-via-way":[[]]},[])
        self.assertEqual(rec["ordered-via-way"]["status_counts"],
                         {"native-projection-contract-not-established":1})

    def test_incidence_candidate_separate_from_ambiguous_or_missing(self):
        one=([("way",1,"from"),("node",101,"via"),("way",2,"to")])
        rows=[[1,0,101,103,1,0,0,[[1,2]]],
              [2,0,102,101,0,0,0,[[1,4]]]]
        k="point-prohibitory"
        self.assertEqual(classify_candidates({k:[one]},rows)[k]["status_counts"],
                         {"unique-incidence-candidate-only":1})
        self.assertEqual(classify_candidates({k:[one]},rows[:1])[k]["status_counts"],{"missing-crosswalk-incident-way":1})
        self.assertEqual(classify_candidates({k:[one]},rows+[[1,1,101,104,0,0,0,[[1,5]]]])[k]["status_counts"],
                         {"ambiguous-exact-incident-arms":1})

    def test_unknown_archive_rejected_before_parsing(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"not-pinned.zip"
            p.write_bytes(b"test not an archive")
            with self.assertRaisesRegex(ValueError,"foreign archive"):
                audit(p)


if __name__=="__main__":
    unittest.main()
