from unittest import TestCase
from gap_access import gap_ends


class GapEnds(TestCase):
    def test_identity_not_coordinate(self):
        self.assertEqual(gap_ends({(1,0):(1,2),(2,0):(3,4)}, {(5,0):(2,3)}),
                         {2:(1,0),3:(2,0)})
        self.assertEqual(gap_ends({(1,0):(1,2)}, {(5,0):(3,4)}),{})
    def test_rejects_ambiguous_cause(self):
        with self.assertRaisesRegex(ValueError,'nonunique'):
            gap_ends({(1,0):(1,2)}, {(3,0):(2,3),(4,0):(2,4)})
