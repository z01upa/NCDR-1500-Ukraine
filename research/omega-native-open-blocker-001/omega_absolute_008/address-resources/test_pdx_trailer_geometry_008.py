from collections import namedtuple
import unittest

from pdx_trailer_geometry_008 import FIVE, fields, nearest, inspect


class Trailer(unittest.TestCase):
    def test_independent_trailer_endianness(self):
        self.assertEqual(fields(b'\x01'*35+FIVE.pack(-50,23,0x15003,7,2)),(-50,23,0x15003,7,2))

    def test_invalid_truncated_row(self):
        with self.assertRaises(ValueError):
            fields(b'\xff'*19)

    def test_straight_classes_symmetry(self):
        for k in range(7):
            x=k*10
            a=nearest(x,2,((0,0),(60,0)))
            b=nearest(x,2,((60,0),(0,0)))
            self.assertEqual((a.q,b.q,a.side,b.side),(k+1,7-k,1,2))

    def test_downstream_chord_differs_from_whole_chord(self):
        a=nearest(10,40,((0,0),(0,40),(20,40)))
        b=nearest(10,40,((0,0),(20,40)))
        self.assertEqual((a.q,a.side,a.dx2),(6,3,0))
        self.assertNotEqual((a.q,a.dx2),(b.q,b.dx2))

    def test_tie_is_not_unique_interior(self):
        a=nearest(3,3,((0,0),(6,0),(6,6)))
        self.assertFalse(a.unique_interior)
        self.assertEqual(a.dx2,9)

    def test_zero_length_does_not_invent_class(self):
        a=nearest(3,3,((1,1),(1,1)))
        self.assertIsNone(a.q)
        self.assertFalse(a.unique_interior)

    def test_field_observation_retains_unsupported_class_and_deduplicates_aliases(self):
        Row=namedtuple('Row','x y wire')
        Cat=namedtuple('Cat','primary secondary')
        good=Row(10,3,b'\0'*20+FIVE.pack(10,3,1,4,2))
        bad=Row(10,3,b'\0'*20+FIVE.pack(10,3,1,8,2))
        class Graph:
            refs=(None,)
            def sub(self,p): return b'',0,2
            def geometries(self,b,p):
                return iter([(k,0,0,100,((0,0),(60,0)),None) for k in range(2)])
        r=inspect([Cat([good,good,bad],[(None,[good,good])])],Graph())
        self.assertEqual(r['stream_distributions']['primary']['rows'],3)
        self.assertEqual(r['coverage']['unique_coordinate_reference_observations'],2)
        self.assertEqual(r['coverage']['both_streams'],1)
        self.assertEqual(r['coverage']['out_of_selector_domain'],1)
        self.assertEqual(r['geometry_deduplicated']['straight']['middle_class_without_projected_midpoint'],1)
        self.assertIn('strict_native_side_not_planar_sign',r['examples_sha256'])


if __name__=='__main__':
    unittest.main()

