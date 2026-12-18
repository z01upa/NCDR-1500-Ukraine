from itertools import product
import unittest
from rd_spatial_coverage import hits,traversed

class Bounds(unittest.TestCase):
    def test_closed_boundary_and_axis_rotation(self):
        boxes=[(2,2,3,3),(0,0,1,1),(4,4,5,5),(0,0,0,0),(1,2,1,3),(4,3,5,3),(5,5,5,5)]
        root=(0,0,5,5)
        for x,y in product(range(-1,7),repeat=2):
            for u,v in product(range(x,7),range(y,7)):
                q=(x,y,u,v)
                self.assertEqual(traversed(boxes,root,q),[i for i in (0,1,3,4,2,5,6) if hits(boxes[i],q)])
    def test_swapped_tree_detectable(self):
        boxes=[(2,2,3,3),(4,4,5,5),(0,0,1,1)]
        rect=(0,0,1,1)
        self.assertTrue(hits(boxes[2],rect))
        self.assertNotIn(2,traversed(boxes,(0,0,5,5),rect))
    def test_outside(self):
        self.assertEqual(traversed([(1,1,1,1)],(1,1,1,1),(2,2,3,3)),[])

if __name__=="__main__":
    unittest.main()
