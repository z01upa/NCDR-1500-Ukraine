"""Synthetic controls for the detached SI geometry layer, never native acceptance."""
from contextlib import redirect_stderr
from io import StringIO
from math import cos, floor, hypot, pi
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from h26_metric_preflight import READER, canon, get_reader, inverse_function, main, preflight
from h26_metric_preflight import private_write, sha, snapped_source, straight_model


SOURCE = b"""<osm><node id="10" lat="50.0000000" lon="36.0000000"/>
<node id="11" lat="50.0000049" lon="36.0000249"/>
<node id="12" lat="50.0000149" lon="36.0000351"/>
<node id="13" lat="50.0000247" lon="36.0000649"/>
<way id="100"><nd ref="10"/><nd ref="11"/><nd ref="12"/><nd ref="13"/></way></osm>"""
XY = ((3600000, 5000000), (3600002, 5000000), (3600004, 5000001), (3600006, 5000002))
COUNT = dict(parcels=2, source_heads=4, logical_s5=3, physical_s5=4, reciprocal_pairs=1, physical_s7=2)
F, T = False, True


def parcel(local, foreign, ends, named, word, s10, extra_flags=0):
    s0 = b"".join(struct.pack("<Hii", 0, *xy) for xy in local)
    s2 = struct.pack("<Hii", 0, *foreign)
    inc = [[] for _ in local]
    s5 = bytearray()
    for edge, pair in enumerate(ends):
        flags = extra_flags
        for k, (ext, slot) in enumerate(pair):
            if ext:
                flags |= 0x1000 << k
            else:
                inc[slot].append((k, edge))
        s5.extend(struct.pack("<HHBBHHI", flags, 0, 255, 255, pair[0][1], pair[1][1], word))
    s4 = bytearray()
    for refs in inc:
        p = len(refs) | sum(side << (4 + k) for k, (side, _) in enumerate(refs))
        v = [e for _, e in refs] + [0] * (4 - len(refs))
        s4.extend(struct.pack("<BB4H", p, 0, *v))
    s7 = b"".join(struct.pack("<HBI", e, 0, rd) for e, rd in named)
    sections = [s0, b"", s2, b"", s4, s5, b"", s7, b"", b"", s10]
    counts = [len(local), 0, 1, 0, len(local), len(ends), 0, len(named), 0, 0, bool(s10)]
    at, index = 46, bytearray()
    for c, raw in zip(counts, sections, strict=True):
        index.extend(struct.pack("<HH", at, c))
        at += len(raw)
    return bytes(index) + struct.pack("<H", len(s10)) + b"".join(sections)


def fixture(source=SOURCE, *, word=1, right_rd=42, s10=b"", missing_copy=False, reverse_occurrence=False, extra_flags=0):
    a = parcel(XY[:2], XY[2], (((F, 0), (F, 1)), ((F, 1), (T, 0))), [(1, 42)], word, s10, extra_flags)
    b = parcel(XY[2:], XY[1], (((T, 0), (F, 0)), ((F, 0), (F, 1))), [(0, right_rd)], word, b"")
    n = 2
    h = bytearray(114)
    h[:18] = b"(*$SIEMENS&^)NO_GO"
    struct.pack_into("<I", h, 86, n)
    struct.pack_into("<4i", h, 94, *XY[0], *XY[3])
    struct.pack_into("<H", h, 112, n)
    at = 114 + 28*n
    cat, parts = bytearray(), []
    for raw, lo, hi in ((a, XY[0], XY[1]), (b, XY[2], XY[3])):
        stored = zlib.compress(raw, 9)
        stored = stored if len(stored) < len(raw) else raw
        cat.extend(struct.pack("<4iIHH", *lo, *hi, at, len(raw), len(stored)))
        parts.append(stored)
        at += len(stored)
    mp0 = bytes(h + cat) + bytes(4*n) + b"".join(parts)
    firstnodes = (11, 10, F) if reverse_occurrence else (10, 11, T)
    cross = [
        [100, 0, *firstnodes, [0, 0], [0, 1], [[0, 0, [F, 0], [F, 1]]]],
        [100, 1, 11, 12, T, [0, 1], [1, 0],
         [[0, 1, [F, 1], [T, 0]]] + ([] if missing_copy else [[1, 0, [T, 0], [F, 0]]])],
        [100, 2, 12, 13, T, [1, 0], [1, 1], [[1, 1, [F, 0], [F, 1]]]],
    ]
    pins = dict(source=sha(source), mp0=sha(mp0))
    summary = dict(schema="mp0-physical-crosswalk-v1", source_sha256=pins["source"],
                   mp0_sha256=pins["mp0"], records_sha256=sha(canon(cross)), source_heads=4,
                   logical_edges=3, physical_s5=3 if missing_copy else 4,
                   reciprocal_pairs=0 if missing_copy else 1, release="NO_GO", address_inference=False)
    cw = canon(dict(summary=summary, records=cross)) + b"\n"
    pins["crosswalk"] = sha(cw)
    return source, mp0, cw, pins


class MetricPreflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reader = staticmethod(get_reader(READER))
        cls.distance = staticmethod(inverse_function("libproj.so.25"))

    def pre(self, data):
        a, m, c, pins = data
        return preflight(a, m, c, self.reader, self.distance, pins=pins, expected=COUNT)

    def test_reproducible_world_units_with_separate_snap_and_no_wire_words(self):
        self.assertEqual(self.distance((0.0, 0.0), (0.0, 1.0)), 111319491)
        data = fixture()
        one, rows = self.pre(data)
        two, rows2 = self.pre(fixture())
        self.assertEqual(canon([one, rows]), canon([two, rows2]))
        self.assertEqual(one["counts"], COUNT)
        self.assertEqual(one["native_words_written"], 0)
        self.assertEqual(one["release"], "NO_GO")
        self.assertEqual(rows[1][2:], rows[2][2:])  # two actual physical copies of one source edge
        self.assertTrue(all(row[-1] is None for row in rows))
        self.assertTrue(any(row[6] != row[7] for row in rows))
        self.assertEqual(one["source_logical_mm_total"], sum(rows[i][6] for i in (0, 1, 3)))
        self.assertTrue(all(row[8] > 0 for row in rows))
        self.assertEqual(one["candidate_logical_units_sum"], sum(rows[i][8] for i in (0, 1, 3)))
        self.assertFalse(one["mp0_emitted"])
        self.assertEqual(sha(data[1]), one["source_binding"]["mp0"])

    def test_straight_model_is_a_candidate_and_reverses_symmetrically(self):
        for i, expected in enumerate((5, 6, 6)):
            self.assertEqual(straight_model(XY[i], XY[i+1]), expected)
            self.assertEqual(straight_model(XY[i+1], XY[i]), expected)
        with self.assertRaisesRegex(ValueError, "outside"):
            straight_model((0, -1), (0, -2))
        with self.assertRaisesRegex(ValueError, "outside"):
            straight_model((0, 1), (0, 1))

    def test_rounded_minor_axis_retains_four_distinct_oem_near_tie_controls(self):
        # (dx, dy, floor midpoint, wire word); CD_7183 and CD_7185 share the
        # same discriminator. Compare scalar evaluation with the stock observations.
        for dx, dy, mid, stored in [(66, 241, 5235313, 889), (106, 129, 4459401, 544),
                                    (32, 27, 6206553, 112), (5, 36, 5293676, 131)]:
            y0 = mid - dy//2
            self.assertEqual(straight_model((0, y0), (dx, y0+dy)), stored)
            rad = pi / 18_000_000
            unrounded_b = 6378137.0 * (1 - 1 / 298.257223563)
            countervalue = hypot(dx*cos(mid*rad)*6378137.0, dy*unrounded_b)*rad*(3937/1200)
            self.assertEqual(floor(countervalue + 0.5), stored + 1)

    def test_decimal_grid_exact_ties(self):
        src = b'<osm><node id="1" lon="36.0000050" lat="50.0000150"/></osm>'
        self.assertEqual(snapped_source(src, {1}), {1: (3600000, 5000002)})

    def test_reject_noncanonical_mp0_first(self):
        s, m, c, pins = fixture()
        with self.assertRaisesRegex(ValueError, "wrong frozen"):
            preflight(s, m + b"\0", c, self.reader, self.distance, pins=pins, expected=COUNT)

    def test_reject_irrecoverable_length_profile(self):
        with self.assertRaisesRegex(ValueError, "placeholder profile"):
            self.pre(fixture(word=2))

    def test_reject_unknown_s10_instead_of_using_chord(self):
        with self.assertRaisesRegex(ValueError, "unexpected section"):
            self.pre(fixture(s10=b"\x01\x00\xfe\xff"))

    def test_reject_shape_flag_even_with_empty_s10(self):
        with self.assertRaisesRegex(ValueError, "S10-bearing"):
            self.pre(fixture(extra_flags=0x8000))

    def test_reject_lost_reciprocal(self):
        with self.assertRaisesRegex(ValueError, "missing reciprocal"):
            self.pre(fixture(missing_copy=True))

    def test_reject_reciprocal_address_drift(self):
        with self.assertRaisesRegex(ValueError, "reciprocal copies disagree"):
            self.pre(fixture(right_rd=43))

    def test_reject_alternative_source_coordinates_even_when_locally_rehashed(self):
        with self.assertRaisesRegex(ValueError, "differs from exact decimal-snapped"):
            self.pre(fixture(SOURCE.replace(b"36.0000000", b"36.1000000")))

    def test_reject_false_osm_occurrence(self):
        with self.assertRaisesRegex(ValueError, "source occurrence"):
            self.pre(fixture(reverse_occurrence=True))

    def test_private_sidecar_and_cli_pin_boundary(self):
        with tempfile.TemporaryDirectory() as d:
            outdir = Path(d)
            files = [outdir / q for q in ("fixture.osm", "fixture.mp0lab", "cross.private.json")]
            for name, raw in zip(files, fixture()[:3], strict=True):
                name.write_bytes(raw)
            private = outdir / "case.NON_DRIVABLE.metrics.private.json"
            with redirect_stderr(StringIO()) as stderr:
                self.assertEqual(main([*map(str, files), "--private-metrics", str(private)]), 2)
            self.assertIn("wrong frozen H26 inputs", stderr.getvalue())
            self.assertFalse(private.exists())
            receipt, rows = self.pre(fixture())
            private_write(private, receipt, rows)
            first = private.read_bytes()
            with self.assertRaises(FileExistsError):
                private_write(private, receipt, rows)
            self.assertEqual(first, private.read_bytes())
            with self.assertRaisesRegex(ValueError, "filename suffix"):
                private_write(outdir / "forbidden.mp0", receipt, rows)
            self.assertEqual({p.name for p in outdir.iterdir()}, {p.name for p in (*files, private)})


if __name__ == "__main__":
    unittest.main()
