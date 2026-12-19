"""OMEGA 006 independent synthetic geometry and held-byte differential tests.

The reference clips each segment against *each rectangle* with rational
slab intersections. It does not call the writer's axis-cut, rounding,
reduction, or vector-decoding functions. No native execution and no OEM bytes used.
"""
from collections import Counter
from copy import deepcopy
from fractions import Fraction as Q
from itertools import permutations, product
from math import gcd
import os
from pathlib import Path
from random import Random
import struct
import unittest
import zlib

from fea_tiles_mf6 import Grid, build, exact_delta_vertices, pieces


def round_half_even(value):
    q, r = divmod(value.numerator, value.denominator)
    twice = r * 2
    return q + (twice > value.denominator or (twice == value.denominator and q % 2 != 0))


def own_axis(near, far, low, high, last):
    movement = far - near
    if movement == 0:
        # Ownership of a seam-aligned stroke is positive-side only. At the
        # declared outer boundary, there is no neighboring positive cell.
        return (Q(0), Q(1)) if low <= near and (near < high or (last and near == high)) else None
    t0, t1 = sorted((Q(low - near, movement), Q(high - near, movement)))
    return t0, t1


def segment_reference(grid, start, end):
    x, y, dx, dy, nx, ny = grid
    xmax, ymax = x + dx * nx - 1, y + dy * ny - 1
    result = []
    for j, i in product(range(ny), range(nx)):
        a, b = x + i * dx, y + j * dy
        xb = own_axis(start[0], end[0], a, min(xmax, a + dx), i + 1 == nx)
        yb = own_axis(start[1], end[1], b, min(ymax, b + dy), j + 1 == ny)
        if xb is None or yb is None:
            continue
        entry, exit_ = max(Q(0), xb[0], yb[0]), min(Q(1), xb[1], yb[1])
        if entry >= exit_:
            continue
        def cut_at(t):
            return tuple(round_half_even(Q(u) + Q(v - u) * t) for u, v in zip(start, end))
        result.append((entry, exit_, j * nx + i, cut_at(entry), cut_at(exit_)))
    result.sort()
    assert result[0][0] == 0 and result[-1][1] == 1
    assert all(a[1] == b[0] for a, b in zip(result, result[1:]))
    return result


def reference(grid, path):
    collapsed = 0
    rows = []
    for a, b in zip(path, path[1:]):
        assert a != b
        for _, _, c, x, y in segment_reference(grid, a, b):
            if x == y:
                collapsed += 1
                continue
            if rows and rows[-1][0] == c and rows[-1][1][-1] == x:
                rows[-1][1].append(y)
            else:
                rows.append((c, [x, y]))
    return tuple((c, tuple(p)) for c, p in rows), collapsed


def cell_box(g, cell):
    x, y, dx, dy, nx, ny = g
    left, bottom = x + dx * (cell % nx), y + dy * (cell // nx)
    return left, bottom, min(left + dx, x + nx * dx - 1), min(bottom + dy, y + ny * dy - 1)


def build_config():
    grid = (0, 0, 10, 10, 3, 3)
    doc = {
        "grids": [list(grid) for _ in range(4)],
        "keys": [[50, 100, 200, 500], [1000, 2000, 5000], [10000, 20000], [50000, 100000, 200000, 500000]],
        "layers": [[]],
    }
    fixed = [
        ((1, 1), (2, 4)), ((2, 4), (6, 4)),  # touching but different source strokes
        ((3, 3), (7, 2)), ((8, 5), (9, 8)),  # explicit pen-up packaging, same cell
        ((0, 1), (19, 18)),                  # rounded-away corner sliver
        ((10, 0), (10, 29)),                # along an internal east/north-owned seam
        ((0, 29), (29, 29)),                # real outer boundary
        ((8, 9), (11, 13), (9, 13), (7, 12)),
        ((21, 21), (1, 1)),                 # reverse exact corner transition
    ]
    rng = Random(864202)
    generated = []
    for _ in range(64):
        a = (rng.randrange(30), rng.randrange(30))
        b = (rng.randrange(30), rng.randrange(30))
        if a != b:
            generated.append((a, b))
    for mask in (7, 3, 3):
        doc["layers"].append([
            {"id": f"piece-{i:03}", "kind": "line190", "mask": mask, "subtype": 1025,
             "parts": [[list(p) for p in path]]}
            for i, path in enumerate(fixed + generated)
        ] + [
            dict(id="label-1", kind="label195", mask=1, label="Seam ", point=[10, 10]),
            dict(id="label-2", kind="label195", mask=1, label="Outer", point=[29, 29]),
        ])
    return grid, doc


def stroke_runs(points):
    result, run = [], []
    for k, p in enumerate(points):
        interior = 0 < k < len(points) - 1
        # Independent formulation from the confirmed native marker semantics:
        # first/last are literal; interior previous equal, or both flanks have
        # equal successive absolute points, makes the center a break.
        repeated = interior and p == points[k - 1]
        outer = interior and k >= 2 and points[k - 2] == points[k - 1] and p == points[k + 1]
        if repeated or outer:
            if run:
                result.append(tuple(run))
            run = []
        else:
            run.append(p)
    if run:
        result.append(tuple(run))
    return tuple(result)


def digest_held_synthetic(blob, doc):
    """Raw readback for the synthetic fixtures only, independent of fea_verify."""
    assert blob[:88] == bytes(88)
    assert int.from_bytes(blob[88:92], "big") == 4
    lines, labels, bridges = Counter(), Counter(), 0
    for i, grid in enumerate(doc["grids"]):
        _, _, _, _, nx, ny = grid
        descriptor_off = 100 + 76 * i
        start = struct.unpack_from(">I", blob, descriptor_off + 72)[0]
        for c in range(nx * ny):
            entry = start + 10 * c
            lo, expanded, n = struct.unpack_from(">IIH", blob, entry)
            hi = struct.unpack_from(">I", blob, entry + 10)[0]
            if not n:
                assert lo == hi and expanded == 0
                continue
            packet = blob[lo:hi]
            if len(packet) != expanded:
                d = zlib.decompressobj()
                packet = d.decompress(packet, expanded + 1)
                assert d.eof and not d.unused_data and not d.unconsumed_tail
            assert len(packet) == expanded
            cursor = 0
            for _ in range(n):
                kind, flag, style, count, x, y, mask = struct.unpack_from(">BBHiiiB", packet, cursor)
                nul = packet.index(b"\0", cursor + 17)
                label = packet[cursor + 17:nul]
                pos = nul + 1
                xx, yy = struct.unpack_from(">ii", packet, pos)
                assert (x, y) == (xx, yy)
                if kind == 195:
                    assert flag == 7 and count == 2 and packet[pos:pos + 8] == packet[pos + 8:pos + 16]
                    labels[i, c, mask, (xx, yy), label] += 1
                    cursor = pos + 16
                    continue
                assert kind == 190 and flag == 2 and not label
                cursor = pos + 8 + 4 * (count - 1)
                points = [(xx, yy)]
                for vx, vy in struct.iter_unpack(">hh", packet[pos + 8:cursor]):
                    xx, yy = xx + vx, yy + vy
                    points.append((xx, yy))
                runs = stroke_runs(points)
                bridges += len(runs) - 1
                for row in runs:
                    lines[i, c, style, mask, row] += 1
            assert cursor == expanded
    return lines, labels, bridges


class IndependentClip(unittest.TestCase):
    def check_path(self, g, p, subject=None):
        subject = Grid(*g) if subject is None else subject
        logical, collapsed = reference(g, p)
        self.assertEqual(pieces(subject, p), (logical, collapsed))
        expected_rev = tuple((i, path[::-1]) for i, path in reversed(logical))
        self.assertEqual(pieces(subject, p[::-1]), (expected_rev, collapsed))
        self.assertEqual((logical[0][1][0], logical[-1][1][-1]), (p[0], p[-1]))
        for i, run in logical:
            x, y, X, Y = cell_box(g, i)
            self.assertTrue(all(x <= a <= X and y <= b <= Y for a, b in run))
        self.assertTrue(all(a[1][-1] == b[1][0] for a, b in zip(logical, logical[1:])))
        return collapsed

    def test_exhaustive_small_negative_origin_pairs_and_reversal(self):
        g = (-4, -3, 3, 2, 3, 4)
        pts = tuple(product(range(-4, 5), range(-3, 5)))
        subject = Grid(*g)
        collapsed = n = 0
        for a, b in permutations(pts, 2):
            collapsed += self.check_path(g, (a, b), subject)
            n += 1
        self.assertEqual(n, 5112)
        self.assertGreater(collapsed, 0)

    def test_polyline_differential_on_variable_slabs(self):
        rng = Random(0x54006)
        total = 0
        for _ in range(313):
            x, y = rng.randrange(-400, 100), rng.randrange(-400, 100)
            dx, dy = (rng.randrange(2, 33) for _ in range(2))
            nx, ny = (rng.randrange(1, 7) for _ in range(2))
            g = (x, y, dx, dy, nx, ny)
            pts = []
            for j in range(rng.randrange(2, 10)):
                # Force a mixture of exact seams, exterior lattice boundary
                # points, and arbitrary integer points.
                X = x + (rng.randrange(nx) * dx if j % 3 == 1 else rng.randrange(dx * nx))
                Y = y + (rng.randrange(ny) * dy if j % 3 == 2 else rng.randrange(dy * ny))
                if not pts or (X, Y) != pts[-1]:
                    pts.append((X, Y))
            if len(pts) > 1:
                self.check_path(g, tuple(pts))
                total += 1
        self.assertGreaterEqual(total, 300)

    def test_half_integer_ties_on_positive_and_negative_seams(self):
        g = (-8, -8, 4, 4, 4, 4)
        for a, b, expected in (
            ((-2, -2), (2, -1), (0, -2)),  # -1.5 rounds to -2
            ((-2, -1), (2, 0), (0, 0)),    # -0.5 rounds to 0
            ((-2, 0), (2, 1), (0, 0)),     # 0.5 rounds to 0
            ((-2, 1), (2, 2), (0, 2)),     # 1.5 rounds to 2
        ):
            with self.subTest(a=a, b=b):
                self.check_path(g, (a, b))
                fragments, _ = pieces(Grid(*g), (a, b))
                self.assertEqual([p[-1] for _, p in fragments[:-1]], [expected])

    def test_exact_seam_ownership_and_point_collapses(self):
        g = (-7, -5, 5, 7, 5, 4)
        for p in (((-2, -5), (-2, 22)), ((-7, 2), (17, 2)), ((17, -5), (17, 22)),
                  ((-7, 22), (17, 22)), ((-6, -4), (17, 22), (-6, -4))):
            with self.subTest(polyline=p):
                self.check_path(g, p)
        self.assertEqual(self.check_path((0, 0, 10, 10, 2, 2), ((0, 1), (19, 18))), 1)

    def test_large_shifted_slabs_do_not_depend_on_float_precision(self):
        for g, p in (
            ((-17_999_999, -9_000_000, 40_000, 30_000, 3, 3),
             ((-17_999_997, -8_999_999), (-17_881_001, -8_910_001), (-17_971_901, -8_979_675))),
            ((16_000_001, 7_000_001, 199_999, 90_001, 8, 8),
             ((16_000_001, 7_000_005), (17_598_993, 7_719_988))),
        ):
            self.check_path(g, p)

    def test_signed16_subdivision_preserves_coverage_not_reversal_bytes(self):
        # Deliberate signed-representation asymmetry: +32768 is not -32768.
        with self.assertRaisesRegex(ValueError, "exact collinear"):
            exact_delta_vertices(((0, 0), (32768, 1)))
        self.assertEqual(exact_delta_vertices(((32768, 1), (0, 0))), ((32768, 1), (0, 0)))
        rng = Random(202606)
        for _ in range(245):
            x, y = rng.randint(-250, 250), rng.randint(-250, 250)
            if not (x or y):
                continue
            units = rng.randrange(1, 4001)
            end = (units * x, units * y)
            step = gcd(abs(end[0]), abs(end[1]))
            x_unit, y_unit = end[0] // step, end[1] // step
            for a, b, vx, vy in (((0, 0), end, x_unit, y_unit), (end, (0, 0), -x_unit, -y_unit)):
                sized = exact_delta_vertices((a, b))
                self.assertEqual((sized[0], sized[-1]), (a, b))
                for p, q in zip(sized, sized[1:]):
                    dx, dy = q[0] - p[0], q[1] - p[1]
                    self.assertTrue(-32768 <= dx <= 32767 and -32768 <= dy <= 32767)
                    self.assertEqual(dx * vy, dy * vx)
                    self.assertGreater(dx * vx + dy * vy, 0)


@unittest.skipUnless("MF006_REPO" in os.environ, "needs pinned project checkout")
class IndependentWire(unittest.TestCase):
    def setUp(self):
        self.repo = Path(os.environ["MF006_REPO"])

    def test_compiled_cell_strokes_match_slab_oracle_with_no_false_connectors(self):
        grid, doc = build_config()
        expected, pts = Counter(), Counter()
        for layer, records in enumerate(doc["layers"]):
            for row in records:
                if row["kind"] == "label195":
                    p = tuple(row["point"])
                    c = ((p[1] - grid[1]) // grid[3]) * grid[4] + (p[0] - grid[0]) // grid[2]
                    pts[layer, c, row["mask"], p, row["label"].encode()] += 1
                    continue
                for p in row["parts"]:
                    for cell, path in reference(grid, tuple(map(tuple, p)))[0]:
                        expected[layer, cell, row["subtype"], row["mask"], path] += 1
        blob, proof = build(self.repo, doc)
        actual, labs, packaged_breaks = digest_held_synthetic(blob, doc)
        self.assertEqual(actual, expected)
        self.assertEqual(labs, pts)
        self.assertGreater(packaged_breaks, 0)
        self.assertEqual(proof["status"], "BLOCKER 001 / NO_GO")
        self.assertEqual(build(self.repo, {**doc, "layers": [x[::-1] for x in doc["layers"]]}), (blob, proof))

    def test_reversed_small_source_keeps_all_strokes_in_wire(self):
        _, source = build_config()
        opposite = deepcopy(source)
        for layer in opposite["layers"]:
            for row in layer:
                if row["kind"] == "line190":
                    row["parts"] = [p[::-1] for p in row["parts"]]
        forward, _ = build(self.repo, source)
        backward, _ = build(self.repo, opposite)
        a, labs_a, _ = digest_held_synthetic(forward, source)
        b, labs_b, _ = digest_held_synthetic(backward, opposite)
        self.assertEqual(labs_a, labs_b)
        self.assertEqual(b, Counter({(level, c, style, mask, path[::-1]): n
                                   for (level, c, style, mask, path), n in a.items()}))

    def test_penup_differential_negative_ambiguous_geometric_join(self):
        # Independently encoded absolute witness: deleting its repeated
        # endpoint makes a real connecting segment, not another pen-up.
        first = ((1, 1), (2, 4))
        last = ((3, 7), (7, 8))
        correctly_flattened = first + first[-1:] + last
        self.assertEqual(stroke_runs(correctly_flattened), (first, last))
        self.assertEqual(stroke_runs(first + last), (first + last,))
        self.assertNotEqual(stroke_runs(first + last), (first, last))

    def test_writer_rejects_cell_beyond_reader_capacity(self):
        _, doc = build_config()
        doc["layers"][1] = doc["layers"][1][:1] + [
            dict(id=f"load-test-{i}", kind="label195", point=[0, 0], label="x" * 34, mask=1)
            for i in range(14706)
        ]
        with self.assertRaisesRegex(ValueError, "held cell exceeds independent reader extent"):
            build(self.repo, doc)


if __name__ == "__main__":
    unittest.main()
