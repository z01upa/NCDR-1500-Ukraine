import struct
import unittest

from fea_vector_mf5 import decode_geometry, encode_parts, runs, PEN_UP, SCREEN_BREAK


def geom(points):
    return struct.pack(">ii", *points[0])+b"".join(
        struct.pack(">hh", b[0]-a[0], b[1]-a[1]) for a,b in zip(points,points[1:]))


class VectorTests(unittest.TestCase):
    def test_interior_repeat_becomes_break_not_duplicate(self):
        pts = ((0,0),(5,1),(5,1),(9,2),(11,-2))
        v = decode_geometry(geom(pts),len(pts))
        self.assertEqual(v.absolute,pts)
        self.assertEqual(v.display,(pts[0],pts[1],PEN_UP,pts[3],pts[4]))
        self.assertEqual(v.repeated_preceding,(2,))

    def test_zero_neighbors_replace_nonrepeat(self):
        pts = ((0,0),(0,0),(8,1),(8,1),(9,1))
        v = decode_geometry(geom(pts),len(pts))
        self.assertEqual(v.repeated_preceding,(1,3))
        self.assertEqual(v.zero_neighbors_only,(2,))
        self.assertEqual(v.display,(pts[0],PEN_UP,PEN_UP,PEN_UP,pts[-1]))

    def test_last_equal_point_stays_real(self):
        pts = ((1,2),(2,3),(2,3))
        v = decode_geometry(geom(pts),len(pts))
        self.assertEqual(v.display,pts)

    def test_normal_two_vertices_even_when_equal_read_only(self):
        pts=((11,-3),(11,-3))
        self.assertEqual(decode_geometry(geom(pts),2).display,pts)

    def test_roundtrip_three_explicit_runs(self):
        parts=(((131,31),(134,33)),((145,49),(148,45),(149,47)),((161,46),(160,50)))
        got=encode_parts(parts)
        self.assertEqual(got,encode_parts(parts))
        count=sum(map(len,parts))+len(parts)-1
        self.assertEqual(runs(decode_geometry(got,count).display),parts)

    def test_duplicate_authored_vertex_and_singleton_refused(self):
        for parts in [(((1,2),(1,2)),), (((1,2),),), ()]:
            with self.subTest(parts=parts), self.assertRaises(ValueError):
                encode_parts(parts)

    def test_touching_parts_require_explicit_merge(self):
        with self.assertRaisesRegex(ValueError,"amalgamate"):
            encode_parts([((0,0),(1,1)),((1,1),(2,2))])

    def test_far_jump_refused_without_lossy_rewrite(self):
        with self.assertRaisesRegex(ValueError,"delta"):
            encode_parts([((0,0),(1,1)),((1,99999),(2,99999))])

    def test_invalid_wire_extent_and_marker_namespace(self):
        with self.assertRaisesRegex(ValueError,"extent"):
            decode_geometry(b"1234",2)
        with self.assertRaisesRegex(ValueError,"namespace"):
            decode_geometry(geom(((-18_000_000,0),(-17_999_999,1))),2)

    def test_bad_screen_marker(self):
        with self.assertRaisesRegex(ValueError,"one-axis"):
            runs([(0,0),(-10_000,0)],SCREEN_BREAK)

    def test_runs_omit_markers_not_real_singletons(self):
        self.assertEqual(runs([PEN_UP,(1,1),PEN_UP,PEN_UP,(2,2),PEN_UP]),(((1,1),),((2,2),)))

    def test_negative_signed_delta_bound(self):
        p=[((30000,0),(-2768,-32768))]
        self.assertEqual(runs(decode_geometry(encode_parts(p),2).display),tuple(p))


if __name__=="__main__":
    unittest.main()
