import pathlib
import tempfile
import unittest

from author_address_index_011 import (
    DB, GRAPH, Geos, Claim, NANO, RoadData, case_for, check_db, e7,
    lattice, name_key, number_key, publish, query, ring_edges, stitch, write_db,
)
from pdx_collision_011 import summarize, TAIL
from intersection_asymmetry_011 import quantify


def coord(*pairs):
    return [(round(x*NANO),round(y*NANO)) for x,y in pairs]


class CoverageTests(unittest.TestCase):
    def test_whole_footprint_not_just_vertices_or_bbox(self):
        rings = [coord((0,0),(4,0),(4,4),(3,4),(3,1),(1,1),(1,4),(0,4),(0,0)),
                 coord((6,0),(8,0),(8,2),(6,2),(6,0))]
        g = Geos(rings)
        try:
            corners=coord((.4,3),(3.6,3),(3.6,3.4),(.4,3.4),(.4,3))
            self.assertTrue(all(g.owners([p],"point")==(0,) for p in corners))
            self.assertEqual(g.owners(corners,"polygon"),())
            small=coord((.4,3),(.8,3),(.8,3.4),(.4,3.4),(.4,3))
            self.assertEqual(g.owners(small,"polygon"),(0,))
        finally:
            g.close()

    def test_shared_boundary_is_not_unique(self):
        rings=[coord((0,0),(2,0),(2,2),(0,2),(0,0)),
               coord((2,0),(4,0),(4,2),(2,2),(2,0))]
        g=Geos(rings)
        try:
            self.assertEqual(g.owners(coord((2,1)),"point"),(0,1))
            self.assertEqual(g.owners(coord((3,1)),"point"),(1,))
        finally:
            g.close()

    def test_stitch_independent_of_direction_but_not_conflation(self):
        self.assertEqual(stitch(((1,2),(3,2),(1,3))),[1,2,3,1])
        with self.assertRaises(ValueError):
            stitch(((1,2),(3,2),(2,4),(4,1),(3,1)))
        self.assertEqual(ring_edges([(0,0),(1,0),(1,1),(0,0)]),
                         ring_edges([(1,1),(1,0),(0,0),(1,1)]))

    def test_case_conflicting_declared_city_stays_quarantined(self):
        data=type("D",(),{"nodes":{314:(0,0)}})
        g=type("Geometry",(),{"owners":lambda _,p,k:(0,)})()
        row = Claim("node",314,2,(),{"addr:housenumber":"4-А","addr:city":"Пісочин",
                                     "addr:street":"X"},False)
        names={(0,"x"):{3}}
        self.assertEqual(case_for(row,data,g,names),(0,None,"4-А",
                         "conflicting_or_unrecognized_declared_city"))

    def test_case_duplicate_literal_rd_stays_ambiguous(self):
        data=type("D",(),{"nodes":{314:(0,0)}})
        g=type("Geometry",(),{"owners":lambda _,p,k:(0,)})()
        row=Claim("node",314,2,(),{"addr:housenumber":"01","addr:street":" X "},False)
        out=case_for(row,data,g,{(0,"x"):{3,4}})
        self.assertEqual(out,(0,None,"01","ambiguous_literal_street_in_domain"))

    def test_case_civil_place_does_not_substitute_street(self):
        row=Claim("node",314,2,(),{"addr:housenumber":"4","addr:place":"X"},False)
        self.assertEqual(case_for(row,None,None,{}),(None,None,"4","place_not_street"))


class LiteralTests(unittest.TestCase):
    def test_names_are_casefolded_not_transliterated_or_expanded(self):
        self.assertEqual(name_key("  Вул.    Х   "), "вул. х")
        self.assertNotEqual(name_key("Вул. Х"),name_key("Вулиця Х"))
        self.assertNotEqual(name_key("A"),name_key("А"))

    def test_numbers_preserve_source_not_nearest_or_ranges(self):
        pairs=(("23А","23A"),("23","023"),("12;14","12"),("4-6","5"),("23-А","23А"))
        for p,q in pairs:
            self.assertNotEqual(number_key(p),number_key(q))
        self.assertEqual(number_key(" 12а/2 "),"12а/2")

    def test_integer_coordinate_rounding_in_both_directions(self):
        self.assertEqual(e7("-1.000025",180),-10_000_250)
        self.assertEqual(lattice(e7("-1.000025",180)),-100002)
        self.assertEqual(lattice(e7("1.000035",180)),100004)
        with self.assertRaises(ValueError):
            e7("180.0000001",180)


class BuildTests(unittest.TestCase):
    def test_actual_sqlite_keeps_repeated_versioned_claims_in_scope(self):
        # The synthetic DB shows lookup mechanics only. Built original/source
        # capsules are separately run in address_controls_011.py.
        street=[(1,0,"A","А"),(2,0,"B","Б"),(3,1,"A","А")]
        aliases=[(0,"a",1,"held-rd-ascii"),(0,"b",2,"held-rd-ascii"),(1,"a",3,"held-rd-ascii")]
        claims=[("node",4,2,0,1,"3","mapped","{}"),("way",8,2,0,1,"3","mapped","{}"),
                ("node",5,3,1,3,"3","mapped","{}"),("node",6,1,0,None,"3","no_literal_street_in_domain","{}")]
        cross=[(0,1,2,4,5,900,1,1),(0,1,2,4,6,901,1,1)]
        with tempfile.TemporaryDirectory() as p:
            file=pathlib.Path(p)/DB
            write_db(file,RoadData({},[],{},{},{}),(street,aliases,claims,[],cross,{},{}),
                     "fixture", "fixture")
            self.assertEqual(check_db(file)["duplicate_search_keys_preserved"],1)
            self.assertEqual(query(file,GRAPH,"KHARKIV","A","3")["resolve"],"multiple_source_claims")
            self.assertEqual(query(file,GRAPH,"PISOCHYN","A","3")["resolve"],"unique_source_claim")
            out=query(file,GRAPH,"KHARKIV","B",cross="A")
            self.assertEqual(len(out["s4_structural_contacts"]),2)
            self.assertFalse(out["native_iof_il_order_or_selection"])
            with self.assertRaises(ValueError):
                query(file,"0"*64,"KHARKIV","A","3")

    def test_no_replace_of_existing_output(self):
        with tempfile.TemporaryDirectory() as p:
            p=pathlib.Path(p); a=p/"work"; b=p/"destination"
            a.mkdir();b.mkdir()
            (b/"original").write_bytes(b"unchanged")
            with self.assertRaises(OSError):
                publish(a,b)
            self.assertEqual((b/"original").read_bytes(),b"unchanged")
            self.assertTrue(a.is_dir())


class OriginalGroupingTests(unittest.TestCase):
    def test_exact_geometry_collision_is_not_full_row_collision(self):
        def make(prefix, word):
            row=prefix+TAIL.pack(3,4,2,word,1)
            return type("R",(),{"x":3,"y":4,"city":0,"wire":row})()
        c=type("Cat",(),{"code":1,"primary":[make(b"p",2),make(b"r",3)],"secondary":[]})
        graph=type("G",(),{"refs":[None],"sub":lambda self,p:(None,0,3)})()
        d=summarize([c],graph)["grouped_function_tests"]
        self.assertEqual(d["geometry"]["different_selector_pair_on_identical_input"],1)
        self.assertEqual(d["geometry_cty_class"]["different_word_4"],1)
        self.assertNotIn("different_selector_pair_on_identical_input",d["exact_other_row_bytes_and_class"])


class OriginalLinkScopes(unittest.TestCase):
    def test_implicit_targets_not_scored_as_absent_and_pairs_single_count(self):
        rows = {0:{1:4,2:12,4:17},1:{0:9,2:15},2:{1:15}}
        counts,ex,_=quantify(rows,[7,7,7,7,7])
        self.assertEqual(counts["target_owner_implicit_not_in_test"],1)
        self.assertEqual(counts["both_owners_explicit_directed_rows"],5)
        self.assertEqual(counts["same_city.different_head"],1)
        self.assertEqual(counts["same_city.reverse_missing"],1)
        self.assertEqual(counts["same_city.same_head"],1)
        self.assertEqual(ex["same_city"]["reverse_missing"],(0,2,12,None))


if __name__=="__main__":
    unittest.main()
