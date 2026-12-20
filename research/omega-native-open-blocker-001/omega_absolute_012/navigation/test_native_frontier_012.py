"""CPU-light tests of the independent oracle/workspace rules, not stock proof."""
import unittest
import native_frontier_012 as a

class TestBounds(unittest.TestCase):
    def test_typed_distinction(self):
        from struct import pack
        self.assertEqual(a.coordinates(pack("<iiI",0,-2,0xFEED0013)),(0,-2,19))
        self.assertNotEqual(a.coordinates(pack("<iiI",0,-2,4)),(0,-2,19))

    def test_key_namespaces(self):
        self.assertEqual(a.key(93,112),"0x0005d070")
        with self.assertRaises(ValueError):
            a.key(92,4097)

    def test_negative_weight_not_interpreted_as_permission(self):
        with self.assertRaisesRegex(ValueError,"weight"):
            a.path_oracle((1,2),((1,2,-2),),1)

    def test_bellman_late_improvement(self):
        self.assertEqual(a.path_oracle((1,2,3,4),((2,4,3),(1,2,20),
            (3,2,2),(1,3,2),(3,4,18)),1),{1:0,2:4,3:2,4:7})

    def test_bellman_correctly_keeps_distant_unreachable_held(self):
        self.assertEqual(a.path_oracle((1,2,3),((1,2,5),),1),{1:0,2:5})

    def test_graph_edge_cannot_escape_scope(self):
        with self.assertRaisesRegex(ValueError,"scope"):
            a.path_oracle((1,2),((1,3,4),),1)

    def test_negative_unreachable_edge_also_rejected(self):
        with self.assertRaisesRegex(ValueError,"weight"):
            a.path_oracle((1,2,3),((2,3,-1),),1)

    def test_push_strict_parent(self):
        self.assertEqual(a.model_mutation([1,2,3],{1:1,2:4,3:2,4:4},"push",4),[1,2,3,4])
        self.assertEqual(a.model_mutation([1,2,3],{1:1,2:4,3:2,4:1},"push",4),[1,4,3,2])

    def test_pop_prefers_left_on_equal_children(self):
        self.assertEqual(a.model_mutation([1,2,3,4],{1:1,2:4,3:4,4:5},"pop",0),[2,4,3])

    def test_pop_descends_on_equal_replacement(self):
        self.assertEqual(a.model_mutation([1,2,3],{1:1,2:4,3:4},"pop",0),[2,3])

    def test_native_repair_oracle_up(self):
        self.assertEqual(a.model_mutation([1,2,3,4],{1:2,2:5,3:3,4:1},"decrease",4),[4,1,3,2])

    def test_no_duplicate_pointer_in_heap_acceptance(self):
        self.assertFalse(a.expected_equal([1,1],[1,1]))
        self.assertTrue(a.expected_equal([1,2],[1,2]))

    def test_real_paths_require_same_end_and_distinct_cost(self):
        r=a.twin_path((1,2,3,4),((1,2,2),(1,3,6),(2,4,3),(3,4,4)),1,3)
        self.assertEqual(r,((2,4),5,(3,4),10))
        self.assertIsNone(a.twin_path((1,2,3,4),((1,2,2),(1,3,6),(2,4,5),(3,4,1)),1,3))

if __name__=="__main__":
    unittest.main()
