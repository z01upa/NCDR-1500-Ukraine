import unittest
from e5_topology_028 import e5,impacts

class CounterfactualTests(unittest.TestCase):
    def test_quantization_ties(self):
        self.assertEqual([e5(x) for x in (-150,-50,50,150) ],[-2,0,0,2])
    def test_bridge_and_parallel_edges_remain_distinct(self):
        rows=[("a",1,2,0,0,10,0),("b",1,2,0,0,10,0),("c",2,3,10,0,20,0)]
        x=impacts(rows)
        self.assertEqual(x["held_dispositions"],{"ALTERNATE_PATH_REQUIRES_OTHER_E5_HOLD":2,"BRIDGE_IN_FULL_UNDIRECTED_SOURCE":1})
        self.assertEqual((x["full_source_components"],x["retained_only_components"]),(1,3))
    def test_alt_via_visible_geometry(self):
        rows=[("a",1,2,0,0,10,0),("b",1,3,0,0,100,0),("c",3,2,100,0,10,0)]
        x=impacts(rows)
        self.assertEqual(x["held_dispositions"],{"ALTERNATE_PATH_WITHOUT_ANY_E5_HOLD":1})
        self.assertEqual(x["net_additional_components"],0)
    def test_same_xy_does_not_unify_typed_nodes(self):
        rows=[("a",1,2,0,0,0,0),("b",3,4,0,0,0,0)]
        x=impacts(rows)
        self.assertEqual((x["full_source_components"],x["typed_nodes"]),(2,4))
if __name__=="__main__":
    unittest.main(verbosity=2)
