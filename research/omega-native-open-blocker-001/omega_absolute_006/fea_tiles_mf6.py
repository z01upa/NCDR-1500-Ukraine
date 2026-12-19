"""Held, bounded FEA LOD cell compiler. Never a device/install resource."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
import importlib.util
import json
from math import gcd
from pathlib import Path
import struct
import sys
import zlib

SCALES = (4, 3, 2, 4)
OEM_PITCH = ((16000, 8000), (20000, 15000), (100000, 75000), (400000, 200000))
# Local style is calibration data supplied explicitly by the caller, not an
# OSM classifier. Only full subtype IDs actually seen in calibration may emit.
# Exact level-wise combos observed in the eight read-only originals; this
# only bounds reviewed values, not the semantic assignment of source roads.
STYLE_MASK = (
    frozenset(),
    frozenset(((258,1),(514,3),(768,7),(769,7),(1024,7),(1025,7))),
    frozenset(((768,1),(769,1),(1024,2),(1024,3),(1025,2),(1025,3))),
    frozenset(((1024,2),(1024,3),(1025,3))),
)
ROW = struct.Struct(">BBHiiiB")
DESC = struct.Struct(">19i")
CELL = struct.Struct(">IIH")
POINT = struct.Struct(">ii")
P = tuple[int, int]
MODULE_BASE = "research/omega-native-open-blocker-001"
SOURCE_STAGE = "omega_absolute_005/fea_vector_mf5.py"
WRITER_STAGE = "research/omega-armageddon/fea/cell_storage.py"


def need(test, message):
    if not test:
        raise ValueError(message)


def load(repo, relative, name, expected):
    path = repo / relative
    need(sha256(path.read_bytes()).hexdigest() == expected, "wrong frozen library revision")
    spec = importlib.util.spec_from_file_location(name, path)
    need(spec is not None and spec.loader is not None, "baseline module unavailable")
    m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m
    spec.loader.exec_module(m)
    return m


class CellCapacity(ValueError):
    """Held readback safety bound, not a recovered stock device limit."""
    def __init__(self, level, cell, logical, n):
        self.level, self.cell, self.logical, self.records = level,cell,logical,n
        super().__init__("held cell exceeds independent reader extent")


def public_tools(repo):
    vector = load(repo, f"{MODULE_BASE}/{SOURCE_STAGE}", "_mf6_fea_vector_seed",
                  "152b1cd9ff19130238ceee751f740b4293fe5e6ccf5f492e678ce64543e89262")
    writer = load(repo, WRITER_STAGE, "_mf6_fea_cell_writer_seed",
                  "8d10b450be07bc9748020e86198fe808b6255be606791c4ddc1ff10c4cef227d")
    return vector, writer


def checked_point(v) -> P:
    need(isinstance(v, (list, tuple)) and len(v) == 2 and
         all(type(n) is int for n in v), "expected an integer xy pair")
    x, y = v
    need(-17_999_999 <= x <= 17_999_999 and -9_000_000 <= y <= 9_000_000,
         "outside reviewed coordinate domain")
    return x, y


@dataclass(frozen=True)
class Grid:
    x: int
    y: int
    dx: int
    dy: int
    nx: int
    ny: int

    def __post_init__(self):
        need(all(type(n) is int for n in (self.x, self.y, self.dx, self.dy, self.nx, self.ny)),
             "grid fields must be integers")
        need(min(self.dx, self.dy) > 1 and min(self.nx, self.ny) > 0 and
             self.nx * self.ny <= 500_000, "grid outside held bounds")
        checked_point((self.x, self.y))
        checked_point((self.X, self.Y))

    @property
    def X(self):
        return self.x + self.nx * self.dx - 1

    @property
    def Y(self):
        return self.y + self.ny * self.dy - 1

    def anchor_owner(self, p):
        x, y = p
        need(self.x <= x <= self.X and self.y <= y <= self.Y,
             "source coordinate outside declared region")
        return (y - self.y) // self.dy * self.nx + (x - self.x) // self.dx

    def box(self, cell: int):
        need(type(cell) is int and 0 <= cell < self.nx * self.ny, "invalid cell ordinal")
        x = self.x + cell % self.nx * self.dx
        y = self.y + cell // self.nx * self.dy
        return x, y, min(self.X, x + self.dx), min(self.Y, y + self.dy)

    def contains(self, cell, pt):
        x, y, X, Y = self.box(cell)
        return x <= pt[0] <= X and y <= pt[1] <= Y


def exact_axis_breaks(a: int, b: int, origin: int, pitch: int):
    if a == b:
        return ()
    lo, hi = sorted((a, b))
    first = (lo - origin) // pitch + 1
    stop = -((origin - hi) // pitch)
    return tuple(Fraction(origin + k * pitch - a, b - a) for k in range(first, stop))


def pieces(grid: Grid, polyline):
    """Deterministic grid cuts of one line, including multi-cell/corner crossings.

    Input is integer coordinates, with at most half a unit quantization error
    per axis at synthetic cuts. A boundary-aligned line gets the east/north
    owner by midpoint; both neighboring retained fragments share one rounded
    cut exactly. This is an explicit author rule, not an inferred OEM tie
    policy. A rounded point-only subfragment is counted, not fabricated.
    """
    line = tuple(checked_point(p) for p in polyline)
    need(2 <= len(line) <= 16_384, "wrong source vertex count")
    for p in line:
        grid.anchor_owner(p)
    fragments = []
    collapsed = 0
    active = []
    prev = None

    def point(a, dx, dy, t):
        return a[0] + dx * t, a[1] + dy * t

    def flush():
        if active:
            fragments.append((prev, tuple(active)))
            active.clear()

    for a, b in zip(line, line[1:]):
        need(a != b, "duplicate material source vertex; use explicit disconnected strokes")
        dx, dy = b[0] - a[0], b[1] - a[1]
        tc = sorted({Fraction(0), Fraction(1),
                     *exact_axis_breaks(a[0], b[0], grid.x, grid.dx),
                     *exact_axis_breaks(a[1], b[1], grid.y, grid.dy)})
        for t0, t1 in zip(tc, tc[1:]):
            owner = grid.anchor_owner(point(a, dx, dy, (t0 + t1) / 2))
            # Fraction.__round__ is exact, ties-to-even, and orientation-symmetric.
            start, end = (tuple(map(round, point(a, dx, dy, t))) for t in (t0, t1))
            need(grid.contains(owner, start) and grid.contains(owner, end),
                 "rounded cut escaped physical owner")
            if start == end:
                collapsed += 1
                continue
            if prev == owner and active and active[-1] == start:
                active.append(end)
            else:
                flush()
                active.extend((start, end))
                prev = owner
    flush()
    need(bool(fragments), "rounding erased whole source line")
    need(fragments[0][1][0] == line[0] and fragments[-1][1][-1] == line[-1] and
         all(a[1][-1] == b[1][0] for a, b in zip(fragments, fragments[1:])),
         "clipping changed connectivity")
    return tuple(fragments), collapsed


def delta_ok(dx,dy):
    return -32768 <= dx <= 32767 and -32768 <= dy <= 32767


def exact_delta_vertices(path):
    """Only insert *collinear lattice* vertices when a delta exceeds signed16."""
    out = [path[0]]
    for a, b in zip(path, path[1:]):
        dx, dy = b[0] - a[0], b[1] - a[1]
        if not delta_ok(dx, dy):
            steps = gcd(abs(dx), abs(dy))
            x, y = dx // steps, dy // steps
            need(delta_ok(x, y), "long delta has no exact collinear lattice split")
            strides = [steps]
            for axis in (x, y):
                if axis:
                    strides.append((32767 if axis > 0 else 32768) // abs(axis))
            stride = min(strides)
            for i in range(stride, steps, stride):
                out.append((a[0] + i * x, a[1] + i * y))
        out.append(b)
    return tuple(out)


def exact_reduce(path):
    """Optional source-independent *exact* collinear simplification only."""
    out = []
    for p in path:
        while len(out) >= 2:
            a, b = out[-2:]
            ux, uy = b[0] - a[0], b[1] - a[1]
            vx, vy = p[0] - b[0], p[1] - b[1]
            if ux * vy != uy * vx or ux * vx + uy * vy <= 0:
                break
            out.pop()
        out.append(p)
    return tuple(out)


def line_rows(vector, subtype, mask, paths):
    """Pack distinct, already clipped paths with explicit MF005 pen-up geometry."""
    def one(ps, encoded):
        anchor = ps[0][0]  # local caller field; native line branch does not project anchor
        count = sum(map(len, ps)) + len(ps) - 1
        return ROW.pack(190, 2, subtype, count, *anchor, mask) + b"\x00" + encoded

    rows = []
    part_group = []
    current = None
    compact = 0
    for path in paths:
        path = exact_delta_vertices(path)
        # Linear memory/time for huge same-cell cohorts: probe the local marker
        # and signed16 bridge incrementally, verify exact bytes once per group.
        if part_group:
            a, b = part_group[-1][-1], path[0]
            count2 = current + len(path) + 1
            if a == b or not delta_ok(b[0]-a[0], b[1]-a[1]) or count2 > 4096:
                rows.append(one(part_group, vector.encode_parts(part_group)))
                part_group = []
        if not part_group:
            current = len(path)
            need(current <= 4096, "clipped path exceeds held row extent")
        else:
            current += len(path) + 1
            compact += 1
        part_group.append(path)
    if part_group:
        rows.append(one(part_group, vector.encode_parts(part_group)))
    return rows, compact


def label_row(mask, text, pt):
    need(type(text) is str and len(text) <= 34 and len(text.rstrip(" ")) > 0 and
         all(0x20 <= ord(c) <= 0x7E for c in text), "unsupported label")
    return ROW.pack(195, 7, 0, 2, *pt, mask) + text.encode("ascii") + b"\x00" + POINT.pack(*pt) * 2


def build(repo, doc):
    """Write an explicit held LOD plan and return file bytes plus metrics."""
    need(isinstance(doc, dict) and set(doc) == {"grids", "keys", "layers"} and
         all(isinstance(doc[c], list) and len(doc[c]) == 4 for c in doc), "strict four-level input")
    vector, writer = public_tools(repo)
    grids = [Grid(*g) for g in doc["grids"]]
    # Exact key routing is separately re-executed by the unchanged stock
    # selector; this local check only guards scope and unambiguous keys.
    keys = [k for level in doc["keys"] for k in level]
    need(tuple(map(len, doc["keys"])) == SCALES and
         all(type(k) is int and 13 < k < 2**31 for k in keys) and len(set(keys)) == 13,
         "invalid level key set")
    need(not doc["layers"][0], "held L0 uses graph lane; do not reclassify features as roads")
    out = bytearray(404)
    logical_max, stored_max = 0, 0
    summary = []
    active_keys = [0]*4
    for level, (g, level_keys, features) in enumerate(zip(grids, doc["keys"], doc["layers"], strict=True)):
        need(isinstance(features, list) and len(features) <= 1_000_000, "too many source records")
        start = 100 + level * DESC.size
        active_keys[:len(level_keys)] = level_keys
        DESC.pack_into(out, start, g.x, g.y, g.X, g.Y, g.dx, g.dy, g.nx, g.ny, 190 if level else 0,
                       len(level_keys), *active_keys, 0, 0, 0, 0, len(out))
        counts = Counter()
        lines = defaultdict(list)
        points = defaultdict(list)
        identities = set()
        for item in features:
            need(isinstance(item, dict) and "id" in item and "kind" in item and "mask" in item,
                 "incomplete feature")
            id_, kind, mask = item["id"], item["kind"], item["mask"]
            need(type(id_) is str and 0 < len(id_) <= 256 and id_ not in identities, "duplicate or bad source ID")
            identities.add(id_)
            need(type(mask) is int and 0 < mask < (1 << SCALES[level]), "incompatible mask for level")
            if kind == "line190":
                need(set(item) == {"id", "kind", "mask", "subtype", "parts"} and
                     type(item["subtype"]) is int and (item["subtype"], mask) in STYLE_MASK[level] and
                     isinstance(item["parts"], list) and 0 < len(item["parts"]) <= 16_384,
                     "explicit known type190 style or parts missing")
                counts["source_line_records"] += 1
                for i, path in enumerate(item["parts"]):
                    reduced = exact_reduce(tuple(checked_point(p) for p in path))
                    counts["exact_collinear_vertices_removed"] += len(path) - len(reduced)
                    fragments, dropped = pieces(g, reduced)
                    counts["rounded_point_only_fragments"] += dropped
                    counts["material_fragments"] += len(fragments)
                    for j, (owner, frag) in enumerate(fragments):
                        lines[(owner, item["subtype"], mask)].append((id_, i, j, frag))
            elif kind == "label195":
                need(set(item) == {"id", "kind", "mask", "label", "point"}, "unknown label parameter")
                pt = checked_point(item["point"])
                points[g.anchor_owner(pt)].append((id_, label_row(mask, item["label"], pt)))
                counts["source_labels"] += 1
            else:
                raise ValueError("polygon/other type has no reviewed author contract")
        need(level == 0 or counts["source_line_records"] > 0,
             "coarse graph lane cannot be suppressed without a compiled line layer")
        buckets = defaultdict(list)
        for (owner, subtype, mask), variants in sorted(lines.items()):
            encoded, compact = line_rows(vector, subtype, mask, [x[-1] for x in sorted(variants)])
            buckets[owner].extend(encoded)
            counts["explicit_pen_up_markers"] += compact
            counts["type190_encoded_rows"] += len(encoded)
        for owner, rows in points.items():
            buckets[owner].extend(row for _, row in sorted(rows))
        cell_count = g.nx * g.ny
        cells = []
        for i in range(cell_count):
            rows = buckets.get(i, ())
            plain = b"".join(rows)
            if len(plain)>1_000_000 or len(rows)>65535:
                raise CellCapacity(level,i,len(plain),len(rows))
            cells.append(writer.Cell(plain, len(rows)))
        directory, payload = writer.emit_cells(cells, len(out) + (cell_count + 1) * CELL.size)
        out += directory + bytes(6) + payload
        high = 0
        last = None
        for pos in range(0, len(directory), CELL.size):
            cur = struct.unpack_from(">I", directory, pos)[0]
            if last is not None:
                high = max(high, cur - last)
            last = cur
        logical_max = max(logical_max, max(map(lambda c: len(c.plain), cells), default=0))
        stored_max = max(stored_max, high)
        summary.append(dict(counts, cell_count=cell_count, occupied_cells=len(buckets)))
    struct.pack_into(">III", out, 88, 4, logical_max, stored_max)
    need(not any(out[:88]), "held prefix must never be enabled")
    blob = bytes(out)
    return blob, dict(schema="mf6-held-fea-lod-v1", status="BLOCKER 001 / NO_GO",
                      sha256=sha256(blob).hexdigest(), bytes=len(blob), levels=summary,
                      zlib_runtime=zlib.ZLIB_RUNTIME_VERSION, level_selectors=[0,190,190,190],
                      evidence_scope="bounded explicit source line/label geometry, no native provider/frame")


def strict_json(path):
    def pairs(items):
        d = dict(items)
        need(len(d) == len(items), "duplicate input key")
        return d
    need(path.stat().st_size <= 96 * 1024 * 1024, "source document too large")
    with path.open("r", encoding="utf-8") as source:
        return json.load(source, object_pairs_hook=pairs, parse_constant=lambda _: need(False, "nonfinite number"))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--held-output", type=Path)
    args = p.parse_args()
    docs = strict_json(args.source)
    blob, report = build(args.repo, docs)
    if args.held_output:
        need(args.held_output.name.endswith(".NON_DRIVABLE.fealab"), "held output suffix required")
        with args.held_output.open("xb") as target:
            target.write(blob)
    report["source_sha256"] = sha256(args.source.read_bytes()).hexdigest()
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
