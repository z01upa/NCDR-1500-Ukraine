import unittest
from topology_fixture import A, B, EDGES, EXPECTED, check

class TopologyOracle(unittest.TestCase):
    def test_hand_pinned_endpoints(self):
        check({node:[(edge,side) for edge,pair in EDGES.items()
                     for side,end in enumerate(pair) if end==node] for node in (A,B)})

    def test_rejects_missing_valid_edge(self):
        with self.assertRaisesRegex(ValueError,"incidence mismatch"):
            check(EXPECTED | {B:EXPECTED[B]-{(201,1)}})

    def test_rejects_wrong_reciprocal_orientation(self):
        with self.assertRaisesRegex(ValueError,"incidence mismatch"):
            check(EXPECTED | {B:(EXPECTED[B]-{(100,1)})|{(100,0)}})

    def test_rejects_duplicate_without_excluding_expected(self):
        with self.assertRaisesRegex(ValueError,"incidence mismatch"):
            check(EXPECTED | {A:[*EXPECTED[A],(100,0)]})
