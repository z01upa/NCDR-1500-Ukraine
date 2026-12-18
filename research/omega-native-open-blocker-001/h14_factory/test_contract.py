import struct
import unittest

from grid_contract import Grid
from header_plan import fea_plan
from native_points import DUP, independent


class Regression(unittest.TestCase):
    def setUp(self):
        self.g=Grid(-769,-1025,766,-2,512,512,3,2)

    def test_axis_aliases_rejected(self):
        g=self.g
        self.assertIsNone(g.owner(g.x-1,g.y+g.dy))
        self.assertIsNone(g.owner(g.x+3*g.dx,g.y))
        self.assertIsNone(g.owner(g.x,g.y+2*g.dy))
        self.assertEqual(g.owner(g.X,g.Y),5)

    def test_exact_limit_guard(self):
        with self.assertRaises(ValueError):
            Grid(0,0,1536,1024,512,512,3,2).validate()

    def test_origin_relative_cell_crop(self):
        g=self.g
        self.assertEqual(g.cells((g.x,g.y,g.x+g.dx,g.y+g.dy)),(0,1,3,4))
        self.assertEqual(g.cells((g.X,g.Y,g.X+1,g.Y+1)),(5,))
        self.assertEqual(g.cells((g.X+1,g.Y,g.X+1,g.Y)),())

    def test_unresolved_header_cannot_be_activated(self):
        with self.assertRaises(ValueError):
            fea_plan(b"(*$SIEMENS&^)"+bytes(110))

    def test_delta_accumulates_after_duplicate_sentinel(self):
        source=struct.pack(">iihhhhhh",10,20,0,0,-5,20,5,-10)
        self.assertEqual(independent(source,4),
                         (((10,20),DUP,(5,40),(10,30)),(5,20,10,40)))


if __name__=="__main__":
    unittest.main()
