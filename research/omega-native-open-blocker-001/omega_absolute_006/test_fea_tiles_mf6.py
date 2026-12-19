import os
from copy import deepcopy
from pathlib import Path
import struct
import unittest

from fea_tiles_mf6 import Grid, build, exact_axis_breaks, exact_delta_vertices, exact_reduce, pieces
from fea_verify_mf6 import verify

r = Path(os.environ.get("MF006_REPO") or Path(__file__).resolve().parents[3])
SRC = dict(grids=[[0,0,10,10,3,3] for _ in range(4)],
           keys=[[50,100,200,500],[1000,2000,5000],[10000,20000],[50000,100000,200000,500000]],
           layers=[[]]+[[
               dict(id="one",kind="line190",subtype=1025,mask=m,parts=[[[1,1],[5,2]],[[6,3],[9,8]]]),
               dict(id="two",kind="line190",subtype=1025,mask=m,parts=[[[1,2],[21,2]]]),
               dict(id="three",kind="label195",point=[10,10],label="ThirD ",mask=1)
           ] for m in (7,3,3)])


class GeometryTests(unittest.TestCase):
    def setUp(self):
        self.g=Grid(-10,-15,10,10,4,4)

    def test_crosses_three_cells_and_matches_midpoints(self):
        got,k=pieces(self.g,[(-7,-9),(24,-9)])
        self.assertEqual(got,((0,((-7,-9),(0,-9))),(1,((0,-9),(10,-9))),(2,((10,-9),(20,-9))),(3,((20,-9),(24,-9)))))
        self.assertEqual(k,0)

    def test_reversal_exact_ties_even(self):
        q=[(-7,-14),(23,17),(25,24)]
        p,k=pieces(self.g,q)
        z,j=pieces(self.g,q[::-1])
        self.assertEqual(z,tuple((i,x[::-1]) for i,x in reversed(p)))
        self.assertEqual(k,j)

    def test_corner_cut_once(self):
        g=Grid(0,0,10,10,3,3)
        out,k=pieces(g,[(1,1),(21,21)])
        self.assertEqual([i for i,_ in out],[0,4,8])
        self.assertEqual(k,0)

    def test_north_or_east_boundary_is_a_deterministic_author_rule(self):
        p,k=pieces(self.g,[(10,-13),(10,16)])
        self.assertEqual([i for i,_ in p],[2,6,10,14])
        self.assertEqual(k,0)

    def test_closed_boundary_retained_in_both_fragments(self):
        left,right=pieces(self.g,[(-9,1),(3,2)])[0]
        self.assertEqual(left[1][-1],right[1][0])
        self.assertTrue(self.g.contains(left[0],left[1][-1]) and self.g.contains(right[0],right[1][0]))

    def test_rounded_tiny_crossing_counted_not_added(self):
        cuts,k=pieces(Grid(0,0,10,10,2,2),[(0,1),(19,18)])
        self.assertEqual((len(cuts),k),(2,1))
        self.assertEqual(cuts[0][1][-1],cuts[1][1][0])

    def test_duplicate_user_point_rejected(self):
        with self.assertRaisesRegex(ValueError,"duplicate"):
            pieces(self.g,[(-7,-9),(-7,-9),(5,6)])

    def test_grid_point_outside_rejected(self):
        with self.assertRaisesRegex(ValueError,"outside"):
            pieces(self.g,[(0,0),(31,0)])

    def test_collinear_reduction_keeps_direction_changes(self):
        self.assertEqual(exact_reduce(((0,0),(1,1),(2,2),(1,1),(0,0))),((0,0),(2,2),(0,0)))

    def test_long_delta_lattice_or_relaxes_nothing(self):
        self.assertEqual(exact_delta_vertices(((0,0),(65534,0))),((0,0),(32767,0),(65534,0)))
        self.assertEqual(exact_delta_vertices(((0,0),(-65536,0))),((0,0),(-32768,0),(-65536,0)))
        with self.assertRaisesRegex(ValueError,"exact collinear"):
            exact_delta_vertices(((0,0),(65534,1)))

    def test_forward_reverse_axis_parameter_relation(self):
        a=exact_axis_breaks(-5,28,-5,8);b=exact_axis_breaks(28,-5,-5,8)
        self.assertEqual(a,tuple(1-v for v in b))
        self.assertFalse(any(v in (0,1) for v in a))


class BuildTests(unittest.TestCase):
    def test_complete_independent_binary_roundtrip(self):
        data, totals=build(r,SRC)
        rows,spans,receipt=verify(data)
        self.assertEqual(data[:88],bytes(88))
        self.assertEqual(len(spans),36)
        self.assertEqual(sum(x.get("kind_195",0) for x in receipt["totals"]),3)
        self.assertEqual(sum(x.get("line_runs",0) for x in receipt["totals"]),15)
        self.assertEqual(sum(x.get("explicit_pen_up_markers",0) for x in totals["levels"]),6)
        self.assertEqual(totals["sha256"],receipt["sha256"])

    def test_source_order_no_binary_change(self):
        d=deepcopy(SRC)
        for x in d["layers"]:x.reverse()
        self.assertEqual(build(r,d),build(r,SRC))

    def test_unsupported_polygon_rejected(self):
        d=deepcopy(SRC);d["layers"][1][0]["kind"]="polygon"
        with self.assertRaisesRegex(ValueError,"no reviewed"):
            build(r,d)

    def test_unpresent_coarse_layer_rejected(self):
        d=deepcopy(SRC);d["layers"][3].clear()
        with self.assertRaisesRegex(ValueError,"without"):
            build(r,d)

    def test_unknown_subtype_and_bad_mask_rejected(self):
        for field,val in (("subtype",11),("mask",8),("mask",1)):
            with self.subTest(field=field):
                d=deepcopy(SRC);d["layers"][1][0][field]=val
                with self.assertRaises(ValueError):
                    build(r,d)

    def test_opaque_or_bad_label_bytes_rejected(self):
        for val in ("АРТЕМ", "", "A\0B","X"*35):
            with self.subTest(label=val):
                d=deepcopy(SRC);d["layers"][2][2]["label"]=val
                with self.assertRaisesRegex(ValueError,"unsupported label"):
                    build(r,d)

    def test_enabled_prefix_and_bad_size_rejected_independently(self):
        data,_=build(r,SRC)
        for at,v in ((0,0x21),(92,0xff)):
            with self.subTest(offset=at):
                bad=bytearray(data);bad[at]=v
                with self.assertRaises(ValueError):verify(bad)

    def test_wrong_directory_for_record_rejected(self):
        data,_=build(r,SRC)
        # Shift a single original directory row's offset by one byte.
        bad=bytearray(data)
        index=struct.unpack_from(">I",bad,100+76+72)[0]
        bad[index+9]=255
        with self.assertRaises(ValueError):verify(bad)

    def test_false_link_not_introduced_when_touching_disconnected_parts(self):
        d=deepcopy(SRC)
        d["layers"][1][0]["parts"]=[[[1,1],[3,4]],[[3,4],[7,8]]]
        data,_=build(r,d)
        rows,_,_=verify(data)
        anywhere=[p for q in rows if q.level==1 and q.kind==190 for p in q.points]
        self.assertIn(((1,1),(3,4)),anywhere)
        self.assertIn(((3,4),(7,8)),anywhere)
        self.assertNotIn(((1,1),(3,4),(7,8)),anywhere)


if __name__=="__main__":
    unittest.main()
