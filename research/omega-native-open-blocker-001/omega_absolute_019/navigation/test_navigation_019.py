"""Exercise the actual author/reader routes, no canned witness objects."""
from copy import deepcopy
import os
from pathlib import Path
import unittest

from navigation_replay_019 import build_case,CASES,context,refuse_cycle


class ExactRoadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.args=tuple(Path(os.environ["OMEGA019_BASE"+str(n)]).resolve() for n in (18,17,16))
        context(*cls.args)
        from lab_build_018 import parse
        cls.pairs,cls.raw,cls.missing=build_case("main",*cls.args)
        cls.doc=parse(cls.raw)
        cls.terrace,cls.terrace_raw,_=build_case("terrace3",*cls.args)
        cls.swt,cls.swt_raw,cls.swt_missing=build_case("switchback3",*cls.args)

    def witness(self,d,a="WEST_EVEN",b="THROUGH_EVEN"):
        return next(x for x in d["layouts"]["A"]["witnesses"] if
            (x["source"]["claim"],x["target"]["claim"])==(a,b))

    def check(self, change, message):
        from route_validation_019 import audit_route
        d=deepcopy(self.doc)
        change(self.witness(d),d)
        with self.assertRaisesRegex(ValueError,message):
            audit_route(self.pairs,d)

    def test_complete_unique_metric_scope(self):
        from route_validation_019 import audit_route
        got=audit_route(self.pairs,self.doc)
        self.assertEqual(set(got),{"a","b"})
        for k in "ab":
            self.assertEqual(len(got[k]),16)
            g=got[k]["WEST_EVEN","THROUGH_EVEN"]
            self.assertEqual(g["witness"]["clipped_stored_metric_units"],4329)
            self.assertEqual(len(g["strokes"]),5)

    def test_wrong_number_same_coordinates(self):
        self.check(lambda w,d:w["source"].__setitem__("number",102),"source claim")

    def test_wrong_side_same_coordinates(self):
        self.check(lambda w,d:w["target"].__setitem__("s8_roadside",1),"target claim")

    def test_true_zero_not_bool_edge_id(self):
        self.check(lambda w,d:w["edge_pieces"][0].__setitem__("physical_s5",False),"physical key")

    def test_s5_reciprocal_substitution(self):
        self.check(lambda w,d:w["edge_pieces"][1].__setitem__("reciprocal_physical_s5",None),"physical key")

    def test_typed_s4_identity_remains_relevant_even_with_xy(self):
        self.check(lambda w,d:w["edge_pieces"][0]["typed_arrival"].__setitem__(2,1),"signed endpoint")

    def test_moved_endpoint_fraction_refused(self):
        self.check(lambda w,d:w["edge_pieces"][0].__setitem__("first_offset",2),"offsets")

    def test_tampered_cost_not_substituted(self):
        self.check(lambda w,d:w.__setitem__("clipped_stored_metric_units",100),"metrics")

    def test_forged_no_path_refused(self):
        self.check(lambda w,d:(w.__setitem__("edge_pieces",None),w.__setitem__("status","NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN")),"positive path")

    def test_candidate_cannot_drop_pair(self):
        self.check(lambda w,d:d["layouts"]["A"]["witnesses"].pop(),"incomplete")

    def test_wrong_layout_identity_refused(self):
        self.check(lambda w,d:d["layouts"]["A"].__setitem__("disabled_edition_sha256","f"*64),"exact MP0")

    def test_actual_terrain_cycle_refused_after_continuity(self):
        got=refuse_cycle(self.terrace,self.terrace_raw)
        self.assertTrue(got["physically_contiguous"])
        self.assertEqual(got["extra_cycle_rows"],3)

    def test_shorter_terrace_turn_refused_without_score_assumption(self):
        from lab_build_018 import parse
        from route_validation_019 import Readback,audit_candidate,row_report
        r=self.terrace["a"][0]
        g=Readback(r)
        edges={x[5]:x[0] for x in r["source_declarations"]["edges"]}
        short=g.arcs[edges[1002],0]
        w=self.witness(parse(self.terrace_raw),*CASES["terrace3"])
        rows=w["edge_pieces"]
        v=[rows[0],row_report(short,short.begin,short.finish),*rows[3:]]
        self.assertTrue(all(x["physical_arrival_s4"]==y["physical_departure_s4"] for x,y in zip(v,v[1:])))
        source,target=(g.anchors[k] for k in CASES["terrace3"])
        with self.assertRaisesRegex(ValueError,"turn, barrier or held history"):
            audit_candidate(g,source,target,v,None)

    def test_switchback_comparable_route_without_fake_FEA_anchors(self):
        from lab_build_018 import parse
        from route_validation_019 import audit_route
        audited=audit_route(self.swt,parse(self.swt_raw))
        self.assertEqual(self.swt_missing,["A","B"])
        for k in "ab":
            self.assertEqual(audited[k]["END_DOOR","START_DOOR"]["witness"]["clipped_stored_metric_units"],2044)

    def test_graphic_roads_and_markers_at_multiple_scales(self):
        from route_render_019 import diagnostic_overlay,read_overlay
        a,b=CASES["terrace3"]
        images=diagnostic_overlay(self.terrace,self.terrace_raw,start=a,target=b)
        result=read_overlay(self.terrace,self.terrace_raw,images,start=a,target=b)
        self.assertEqual(len(images),11)
        views=result["a"]["viewports"]
        self.assertEqual([x["route_pixels"] for x in views],[161,161,321,81,0])
        self.assertEqual([x["endpoint_marker_pixels"] for x in views],[10,10,10,10,0])
        self.assertEqual([x["scale"] for x in views],[200000,200000,100000,500000,200000])
        self.assertNotEqual(views[0]["endpoint_centers"],views[1]["endpoint_centers"])

    def test_exact_held_reverse_never_draws(self):
        from route_render_019 import diagnostic_overlay,OVERLAY
        from lab_build_018 import parse
        b,a=CASES["terrace3"]
        result=diagnostic_overlay(self.terrace,self.terrace_raw,start=a,target=b)
        self.assertEqual(set(result),{OVERLAY})
        self.assertEqual(parse(result[OVERLAY])["layouts"]["b"]["status"],
                         "NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN")

    def test_coincident_exact_query_never_draws(self):
        from route_render_019 import diagnostic_overlay,OVERLAY
        from lab_build_018 import parse
        a,_=CASES["main"]
        result=diagnostic_overlay(self.pairs,self.raw,start=a,target=a)
        self.assertEqual(set(result),{OVERLAY})
        self.assertEqual(parse(result[OVERLAY])["layouts"]["b"]["status"],
                         "COINCIDENT_EXACT_S8_POSITION")

    def test_missing_exact_query_never_falls_back(self):
        from route_render_019 import diagnostic_overlay
        with self.assertRaisesRegex(ValueError,"not exact S8"):
            diagnostic_overlay(self.pairs,self.raw,start="UNKNOWN",target="THROUGH_EVEN")

    def test_wrong_physical_FEA_and_unbound_hash(self):
        from route_render_019 import diagnostic_overlay
        wrong={**self.pairs,"a":(*self.pairs["a"][:2],self.pairs["b"][2])}
        with self.assertRaisesRegex(ValueError,"mixed edition"):
            diagnostic_overlay(wrong,self.raw)

    def test_png_crc_observed_before_using_pixels(self):
        from route_render_019 import diagnostic_overlay,read_png
        from compose_017 import W,H
        image=diagnostic_overlay(self.pairs,self.raw)["ROUTE-A-PAN90.NON_DRIVABLE.png"]
        with self.assertRaisesRegex(ValueError,"CRC"):
            read_png(image[:-1]+b"!",W,H)
