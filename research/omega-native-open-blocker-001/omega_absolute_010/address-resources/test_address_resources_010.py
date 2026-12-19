"""Synthetic unit controls; the pinned originals and H26 are separate CLI replays."""
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from struct import pack, unpack_from
import unittest

import il_iof_rebuild_010 as link
import pdx_author_projection_010 as author
import pdx_pack_010 as pdx

REPO = Path(__file__).resolve().parents[4]


def point(city, xy=(4, 3), token=0, name=b"LAB POINT"):
    return name + b"\0LAB RD\0" + pack(">II", token, city) + b"LAB CITY\0\0" + pack(">iiIII", *xy, 0, 0, 0)


def category(code, rows, secondary, *, mode=1, declared=9, step=(10, 10)):
    return pdx.Category(code, b"LAB CATEGORY", declared, mode, step, tuple(rows), tuple(secondary))


def lab_header(kind, count, size):
    return b"SIEMENS" + bytes(77) + pack("<HII", kind, count, size)


class PackedPDX(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.primary = pdx.helper(REPO, "primary")
        cls.secondary = pdx.helper(REPO, "secondary")
        cls.decoder = pdx.helper(REPO, "coherence")

    @property
    def pair(self):
        return (
            category(44, (point(0), point(2)), (point(2),)),
            category(10, (point(1, xy=(14, 5)),), (point(1, xy=(14, 5)), point(1, xy=(14, 6)))),
        )

    def rebuild(self, seq, cities=3, bounds=(0,0,20,20)):
        return lab_header(26,0,0) + pdx.compile_body(self.primary, self.secondary, bounds, cities, seq)

    def test_global_offsets_modes_explicit_order_and_secondary_only(self):
        body = self.rebuild(self.pair)
        h = pdx.HEAD.unpack_from(body, 94)
        self.assertEqual((h[6],h[8],h[10],h[12],h[14]), (2,3,3,2,3))
        x = self.secondary.original_categories(body)
        x = list(x)
        self.assertEqual([r.code for r in x], [44,10])
        self.assertEqual([(r.grid.nx,r.grid.ny) for r in x],[(2,2),(2,2)])
        self.assertEqual([r[2] for r,_ in x[1].secondary],[len(self.pair[0].secondary_rows[0])])
        self.assertEqual(x[1].secondary[0][1][1].wire, point(1,xy=(14,6)))

    def test_mode2_atomic_cover_not_lexical(self):
        selected = (point(1),)
        rows = 66 * (point(0),) + 2 * (point(1),) + (point(2),)
        data = self.rebuild((category(1, rows, selected, mode=2),))
        h = pdx.HEAD.unpack_from(data, 94)
        pair = list(pdx.INDEX.iter_unpack(data[h[9]:h[11]]))
        self.assertEqual([(k,n) for k,n,_ in pair],[(0,68),(2,1)])

    def test_preserve_reviewed_noncanonical_category_order(self):
        self.assertNotEqual(self.rebuild(self.pair), self.rebuild(self.pair[::-1]))

    def test_bad_duplicate_category_and_bool_type(self):
        with self.assertRaises(ValueError):
            self.rebuild((self.pair[0], self.pair[0]))
        with self.assertRaises(ValueError):
            self.rebuild((replace(self.pair[0],code=True),))

    def test_no_foreign_cty_or_outside_primary(self):
        for raw in (point(3), point(1, xy=(20,0))):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.rebuild((replace(self.pair[0], primary_rows=(raw,)),))

    def test_reverse_primary_city_order_and_trailing_wire(self):
        for raws in ((point(1), point(0)), (point(0) + b"TRAILING",)):
            with self.subTest(raws=raws), self.assertRaises(ValueError):
                self.rebuild((replace(self.pair[0], primary_rows=raws),))

    def test_empty_secondary_category_but_not_region(self):
        a, b = self.pair
        data = self.rebuild((replace(a, secondary_rows=()), b))
        self.assertFalse(list(self.secondary.original_categories(data))[0].secondary)
        with self.assertRaises(ValueError):
            self.rebuild((replace(a, secondary_rows=()),))

    def test_ambiguous_unordered_selected_spatial_rows_rejected(self):
        a = replace(self.pair[0], secondary_rows=(point(1,xy=(15,5)),point(1,xy=(5,5))))
        with self.assertRaises(ValueError):
            self.rebuild((a,))

    def test_stored_zip1_pages_safe(self):
        wire = b"A" * 3072
        # SHA-derived synthetic data independent of zlib's PRNG assumptions.
        random = b"".join(pdx.hashlib.sha256(i.to_bytes(2,"little")).digest() for i in range(96))
        logical = wire+random+wire[:100]
        encoded = pdx.pack_zip1(logical)
        check = pdx.matched_pages(encoded, encoded)
        self.assertEqual(check["stored_original_pages"],1)
        self.assertEqual(check["exact_page_payloads"],3)
        self.assertEqual(self.decoder.zip1(encoded)[0],logical)


class AuthorProjection(unittest.TestCase):
    def setUp(self):
        a = (b'<osm version="0.6"><node id="1" version="1" lon="1" lat="2">'
             b'<tag k="name" v="A"/><tag k="shop" v="books"/></node>'
             b'<node id="7" version="2" lon="1" lat="2">'
             b'<tag k="public_transport" v="stop_position"/><tag k="name" v="B"/></node>'
             b'<way id="3" version="1"><nd ref="1"/><nd ref="8"/>'
             b'<tag k="highway" v="residential"/><tag k="name" v="LAB ROAD"/></way>'
             b'<way id="9" version="1"><nd ref="1"/><nd ref="8"/><tag k="name" v="CAFE"/><tag k="amenity" v="cafe"/></way></osm>')
        self.points, self.roads, self.stats = author.parse_xml(BytesIO(a))

    def test_source_shape_stays_points_only(self):
        self.assertEqual(set(self.points),{1,7})
        self.assertEqual(self.roads,{3:(1,(1,8))})
        self.assertEqual(self.stats["named_way_candidates_no_point_generated"],1)
        self.assertEqual(self.points[1]["author_lattice_point_xy"],[100000,200000])

    def test_deck_no_nearest_and_no_selector(self):
        hit = {"way_occurrence": [3,1,0,1,8], "rd_ordinal": 3, "edge_cty_ordinal": 1,
               "physical_s5": [2,9], "pdx_projectable_s5_be32_hex": "00002009",
               "endpoint_in_source_order": 0}
        f, c, _ = author.assemble(self.points,{1:[hit]})
        self.assertEqual(c["named_points_with_exact_s7_links"],1)
        index=author.json_strict(f[author.CITY])
        self.assertEqual(index,{"1":[0]})
        rows=[author.json_strict(r) for r in f[author.DECK].splitlines()]
        self.assertEqual(rows[1]["author_lattice_point_xy"],rows[0]["author_lattice_point_xy"])
        self.assertFalse(rows[1]["s5_candidates"])
        self.assertNotIn("selector",str(rows))
        self.assertEqual(author.readback_members(f)["physical_key_fragments"],1)
        f[author.DECK] = f[author.DECK].replace(b"00002009", b"00002010")
        with self.assertRaises(ValueError):
            author.readback_members(f)

    def test_cty_must_match_exact_rd_owner(self):
        author.verify_ordinal(0,1,[1],2)
        with self.assertRaises(ValueError):
            author.verify_ordinal(0,0,[1],2)

    def test_output_ordinary_suffix_only(self):
        with self.assertRaises(ValueError):
            author.output_name(Path("a.PDX"))
        author.output_name(Path("a.NON_DRIVABLE.pdx-source"))


class ILIOF(unittest.TestCase):
    def fixture(self):
        rd = b"".join(pack("<II",0,((i%2)<<8))+bytes(16)+f"LAB {i}".encode().ljust(36,b"\0") for i in range(3))
        types = bytes(54) + bytes(13) + b"TYPE" + bytes(37)
        return lab_header(4,3,94+len(rd))+rd, lab_header(1,2,94+len(types))+types

    def test_offsets_label_cache_and_implicit_hint(self):
        rd, typ = self.fixture()
        plan = (
            (0, None, ((2,7,b"abc"),(1,8,b"def"))),
            (1, 31, ()),
            (2, None, ((1,8,b"g00"),(0,7,b"k00"))),
        )
        a,b,counts,h,first = link.build_tables(rd,typ,plan)
        self.assertEqual(counts["explicit_rows"],4)
        self.assertEqual(counts["implicit_nonzero_hint"],1)
        self.assertEqual(first[11:-1],b"LAB 2")
        self.assertEqual(first[8:11],b"abc")
        self.assertIn(b"LAB 1 TYPE\0",b)
        self.assertEqual(h,{0:{7,8}})
        self.assertEqual(unpack_from("<IH",a,16),(0,0x8000|31))
        self.assertEqual(tuple(link.source_decisions(rd[:84]+a,rd[:84]+b,3)),plan)

    def test_reject_incomplete_owner_or_hint_with_implicit_entries(self):
        rd, typ = self.fixture()
        with self.assertRaises(ValueError):
            link.build_tables(rd,typ,((0,2,((1,1,b"123"),)),))
        with self.assertRaises(ValueError):
            link.build_tables(rd,typ,((0,2,()),(2,3,())))

    def test_reject_cross_edition_typed_vocabulary(self):
        rd, typ = self.fixture()
        with self.assertRaises(ValueError):
            link.build_tables(rd,typ[:48]+b"TEST"+typ[52:],())

    def test_graph_continuation_is_not_a_head(self):
        # Synthetic parcel with one degree-five two-slot S4 and one short head.
        data = bytearray(46+30)
        data[16:22] = pack("<HHH",46,3,76)
        data[46] = 5
        data[66] = 1
        mp = bytearray(114+28)
        mp[:13] = b"(*$SIEMENS&^)"
        mp[86:90] = pack("<I",1)
        mp[112:114] = pack("<H",1)
        mp[130:138] = pack("<IHH",len(mp),len(data),len(data))
        wire = bytes(mp)+bytes(data)
        self.assertEqual(link.verify_physical_heads(BytesIO(wire),0,len(wire),{0:{0,2}})
                         ["distinct_exact_s4_heads"],2)
        with self.assertRaises(ValueError):
            link.verify_physical_heads(BytesIO(wire),0,len(wire),{0:{1}})


if __name__=="__main__":
    unittest.main()
