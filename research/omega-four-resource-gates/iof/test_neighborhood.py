from unittest import TestCase
from neighborhood import audit
class NeighborTest(TestCase):
    def test_radius_and_disconnected_control(self):
        edges={0:{5},5:{0,6},6:{5,7},7:{6}}
        labels={0:{12},5:{13},6:{14},7:{15},50:{20}}
        counts=audit(edges,labels,[(12,13,0),(12,14,0),(12,15,0),(12,20,0)])
        self.assertEqual(counts['true_local'],0)
        self.assertEqual(counts['true_one_hop'],1)
        self.assertEqual(counts['true_two_hops'],2)
        self.assertEqual(counts['true_one_hop_new_target'],1)
        self.assertEqual(counts['shifted_two_hops'],0)
