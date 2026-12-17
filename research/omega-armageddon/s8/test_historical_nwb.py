import unittest
from historical_nwb import orientations,screen


class HistoricalGeometry(unittest.TestCase):
    def test_reversed_only(self):
        a=[(0,0),(12,0)]
        self.assertEqual(orientations(a,a[::-1],1),(-1,))
        self.assertEqual(screen([a],[a[::-1]],1,{0:123})['control_orientation'],{'123':-1})

    def test_same_endpoints_but_different_curve(self):
        self.assertEqual(orientations([(0,0),(25,0)],
                                      [(0,0),(12,6),(25,0)],5),())

    def test_both_sides_of_join_must_be_unambiguous(self):
        a=[(0,0),(20,0)]
        for lhs,rhs in (([a,a],[a]),([a],[a,a])):
            res=screen(lhs,rhs,1)
            self.assertEqual(res['unique'],0)
            self.assertEqual(res['ambiguous_nwb'],len(lhs))
