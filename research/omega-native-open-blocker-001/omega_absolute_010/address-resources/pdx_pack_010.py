"""Rebuild the complete PDX ZIP1 envelope of SHA-pinned original editions.

Compile body-only for already evidenced categories; never infer POI rows,
selection, category modes, editor identity, or an authored OEM header.
The CLI permits only pinned original round trips and no installable output.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
from struct import Struct, unpack_from
import sys
import zlib

BASE = "8768613593da0e81b8aa71d5d656eb06712d28c3"
TREE = Path("research/omega-native-open-blocker-001")
SPECS = {
    "primary": ("omega_absolute_005/pdx_primary_mf5.py", "d3f6f36e4c8fa626ba68b26645adc8295723ef02ad304f06a69284477288a127"),
    "secondary": ("omega_absolute_006/pdx_secondary_mf6.py", "90993441f2badebdc5fd234739962b907b4458c212502cf67234818b10dccb94"),
    "coherence": ("map_factory_004/resource_coherence.py", "f22747bd9b17e0396d613406823216e18b7146ef5197646dcbf55075c5c4725e"),
}
ID_ORDER = ("7178", "7182", "7183", "7184", "7185", "7186", "7187", "7188")
PAGE = 3072
MAX_BYTES = 128 * 2**20
MAX_WIRE = 4096
MIN_WIRE = 32
U32 = 2**32 - 1
HEAD = Struct(">6i10I")
CATEGORY = Struct(">10IB")
INDEX = Struct(">III")
ZIP = Struct("<4sIII")
ORIGINAL_SUFFIX = ".NON_DRIVABLE.original-pdx"
PREFIX = 94
CAT_START = PREFIX + HEAD.size


def need(value, detail):
    if not value:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(data):
    return (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def helper(repo, role, *, pins=SPECS):
    rel, expected = pins[role]
    original = repo / TREE / rel
    payload = original.read_bytes()
    need(sha(payload) == expected, f"changed frozen helper: {role}")
    spec = importlib.util.spec_from_loader(
        f"omega010_frozen_pdx_{role}", loader=None, origin=str(original)
    )
    m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m
    exec(compile(payload, str(original), "exec"), vars(m))
    return m


@dataclass(frozen=True)
class Category:
    """An explicit membership/order/category decision, not discovered POIs."""

    code: int
    label: bytes
    declared_rows: int
    mode: int
    pitch: tuple[int, int]
    primary_rows: tuple[bytes, ...]
    secondary_rows: tuple[bytes, ...]


def valid_uint(x):
    return type(x) is int and 0 <= x <= U32


def wire_row(secondary, raw, cities, grid):
    need(type(raw) is bytes and MIN_WIRE <= len(raw) <= MAX_WIRE, "bad reviewed row extent")
    row, end = secondary.parse_row(raw, 0, len(raw))
    need(end == len(raw), "trailing bytes in reviewed row")
    need(0 <= row.city < cities, "reviewed row escapes pinned CTY domain")
    grid.key(row.x, row.y)  # Bounding predicate also applies to primary rows.
    return row


def compile_body(primary, secondary, bounds, cities, categories):
    """Return bytes for the region/catalog/payload after 94 bytes, not a PDX file.

    Bounds, CTY membership, labels, ordering, pitch, declared per-category
    counters, and both row streams are explicit reviewed inputs. The payload
    offsets of both directory arrays are global, relative to their respective
    payload starts, not local to a category and not file-relative.
    """
    need(type(cities) is int and 0 < cities <= U32, "invalid CTY extent")
    need(type(bounds) is tuple and len(bounds) == 4, "bad half-open bounds")
    need(type(categories) is tuple and 0 < len(categories) <= 1024, "bad reviewed category extent")
    catalog, index1, payload1, index2, payload2 = (bytearray() for _ in range(5))
    rows1 = rows2 = 0
    seen = set()
    for c in categories:
        need(type(c) is Category and valid_uint(c.code) and c.code not in seen and
             valid_uint(c.declared_rows) and type(c.mode) is int and c.mode in (1, 2),
             "duplicate or invalid reviewed category")
        need(type(c.pitch) is tuple and len(c.pitch) == 2 and type(c.label) is bytes and
             1 <= len(c.label) <= 255 and b"\0" not in c.label, "bad reviewed category label/pitch")
        need(type(c.primary_rows) is tuple and c.primary_rows and
             type(c.secondary_rows) is tuple, "explicit primary and secondary occurrence sequences required")
        seen.add(c.code)
        grid = secondary.Grid(*bounds, *c.pitch)
        b1, r1, _ = primary.compile_primary(
            c.mode,
            (primary.CityRow(raw, wire_row(secondary, raw, cities, grid).city)
             for raw in c.primary_rows),
            start_offset=len(payload1),
        )
        if c.secondary_rows:
            # Basis is actual reviewed secondary order. Substituting primary
            # membership would silently lose genuine secondary-only entries.
            last = -1
            for raw in c.secondary_rows:
                r = wire_row(secondary, raw, cities, grid)
                key = grid.key(r.x, r.y)
                need(key >= last, "explicit secondary plan must be cell-major, stable within cell")
                last = key
            b2, r2 = secondary.compile_secondary(grid, c.secondary_rows, start_offset=len(payload2))
        else:
            b2, r2 = b"", b""
        catalog.extend(c.label + b"\0")
        catalog.extend(CATEGORY.pack(
            c.code, c.declared_rows, len(b1) // INDEX.size, len(index1),
            grid.dx, grid.dy, grid.nx, grid.ny, len(b2) // INDEX.size, len(index2), c.mode,
        ))
        index1.extend(b1)
        payload1.extend(r1)
        index2.extend(b2)
        payload2.extend(r2)
        rows1 += len(c.primary_rows)
        rows2 += len(c.secondary_rows)
        need(sum(map(len, (catalog, index1, payload1, index2, payload2))) <= MAX_BYTES - CAT_START,
             "bounded PDX logical extent exceeded")
    need(rows2 > 0, "empty secondary region is unestablished")
    i1 = CAT_START + len(catalog)
    d1 = i1 + len(index1)
    i2 = d1 + len(payload1)
    d2 = i2 + len(index2)
    x, y, xx, yy = bounds
    region = HEAD.pack(x, y, xx, yy, xx - x, yy - y, len(categories), CAT_START,
                       len(index1) // INDEX.size, i1, rows1, d1,
                       len(index2) // INDEX.size, i2, rows2, d2)
    return b"".join((region, catalog, index1, payload1, index2, payload2))


def pack_zip1(logical):
    """Deterministic ZIP1/3072; equal extents mean stored, not compressed."""
    need(PREFIX <= len(logical) <= MAX_BYTES, "ZIP1 logical limit")
    pages = []
    for start in range(0, len(logical), PAGE):
        page = logical[start : start + PAGE]
        coded = zlib.compress(page, level=9)
        pages.append(coded if len(coded) < len(page) else page)
    offsets = [ZIP.size + 4 * (len(pages) + 1)]
    for page in pages:
        offsets.append(offsets[-1] + len(page))
    need(offsets[-1] <= U32, "ZIP1 exceeds 32-bit transport")
    offsets_bytes = b"".join(o.to_bytes(4, "little") for o in offsets)
    return ZIP.pack(b"zip\1", PAGE, len(logical), max(map(len, pages))) + offsets_bytes + b"".join(pages)


def frozen_stock_inputs(repo, image_id, image, c):
    need(image_id in ID_ORDER, "not an approved original map-only edition")
    # Verify on the same read-only descriptor used for both namespace extents.
    fd = os.open(image, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 64 * 2048 < st.st_size <= 1 << 30, "bounded original image")
        need(hashlib.file_digest(f, "sha256").hexdigest() == c.PIN_ISOS[image_id], "original ISO pin mismatch")
        h = c.helpers(repo)
        extents = c.directories(f, h, st.st_size)
        raw = {}
        for role in ("MP0", "CTY", "PDX"):
            matches = [extent for n, extent in extents.items() if n.endswith("." + role)]
            need(len(matches) == 1, "resource absent or alias ambiguous")
            start, size, isdir = matches[0]
            cap = 512 * 2**20 if role == "MP0" else MAX_BYTES
            need(not isdir and (114 if role == "MP0" else PREFIX) <= size <= cap,
                 "invalid " + role + " resource extent")
            if role == "MP0":
                # The exact ISO pins the entire graph. Digest its exact extent
                # on the same descriptor without allocating then keeping a full MP0.
                f.seek(start)
                digest = hashlib.sha256()
                left = size
                head = f.read(114)
                need(len(head) == 114, "truncated original MP0 prefix")
                digest.update(head)
                left -= len(head)
                while left:
                    b = f.read(min(2**20, left))
                    need(b, "truncated original MP0 extent")
                    digest.update(b)
                    left -= len(b)
                mp0 = digest.hexdigest(), head
            else:
                raw[role] = h.at(f, start, size, st.st_size)
        end = os.fstat(f.fileno())
        need((st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
             (end.st_size, end.st_mtime_ns, end.st_ctime_ns), "original changed during read")
    return raw, mp0


def stock_plan(primary, secondary, logical, cty):
    """Extract only stable source/selection decisions, discarding all offsets."""
    head = HEAD.unpack_from(logical, PREFIX)
    i1 = head[9]
    label_cursor = CAT_START
    counts = Counter()
    decisions = []
    for c in secondary.original_categories(logical):
        label, p = secondary.until(logical, label_cursor, i1)
        label_cursor = p + CATEGORY.size
        prim = tuple(row.wire for row in c.primary)
        sec = tuple(row.wire for _, rows in c.secondary for row in rows)
        counts["primary_rows"] += len(prim)
        counts["secondary_rows"] += len(sec)
        counts["categories_mode_" + str(c.mode)] += 1
        counts["categories_declared_not_actual_primary"] += c.declared_rows != len(prim)
        counts["empty_secondary_categories"] += not sec
        counts["exact_extent_divisions"] += int((c.grid.xmax - c.grid.xmin) % c.grid.dx == 0)
        counts["exact_extent_divisions"] += int((c.grid.ymax - c.grid.ymin) % c.grid.dy == 0)
        counts["secondary_only_exact_rows"] += sum((Counter(sec) - Counter(prim)).values())
        counts["secondary_order_lexical_fail"] += sum(
            tuple(r.wire for r in rows) != tuple(sorted(r.wire for r in rows))
            for _, rows in c.secondary
        )
        decisions.append(Category(c.code, label, c.declared_rows, c.mode, (c.grid.dx, c.grid.dy), prim, sec))
    need(label_cursor == i1 and len(decisions) == head[6], "catalogue ended off boundary")
    need(sum(c.declared_rows != len(c.primary_rows) for c in decisions) ==
         counts["categories_declared_not_actual_primary"], "declared count consistency")
    cities = len(primary.cty_table(cty))
    return tuple(head[:4]), cities, tuple(decisions), dict(counts)


def rejected(fn):
    try:
        fn()
    except (ValueError, OverflowError):
        return True
    raise ValueError("negative control unexpectedly accepted")


def crosscheck(primary, secondary, physical, expected, cty, evidence):
    """Read rebuilt ZIP1 with an independent decoder and both frozen readers."""
    logical = evidence.zip1(physical, author=False)[0]
    need(logical == expected, "independent ZIP1 read-back differs")
    a = {"primary_buckets": 0, "secondary_buckets": 0, "primary_rows": 0, "secondary_rows": 0}
    for p in primary.stock_categories(logical, cty):
        a["primary_buckets"] += len(p.entries)
        a["primary_rows"] += len(p.wire_rows)
    for s in secondary.original_categories(logical):
        a["secondary_buckets"] += len(s.secondary)
        a["secondary_rows"] += sum(len(rows) for _, rows in s.secondary)
    return a


def matched_pages(physical, other):
    _, step, size, _ = ZIP.unpack_from(physical)
    _, s, q, _ = ZIP.unpack_from(other)
    need(step == s == PAGE and size == q, "different ZIP1 logical extent")
    n = (size + step - 1) // step
    off = unpack_from(f"<{n+1}I", physical, ZIP.size)
    new = unpack_from(f"<{n+1}I", other, ZIP.size)
    return {
        "pages": n,
        "exact_page_payloads": sum(
            physical[a:b] == other[c:d]
            for a, b, c, d in zip(off, off[1:], new, new[1:])
        ),
        "stored_original_pages": sum(b - a == min(step, size - step * j)
                                     for j, (a, b) in enumerate(zip(off, off[1:]))),
        "same_offsets": off == new,
    }


def replay(repo, image_id, image, *, negatives=False, out_dir=None):
    p, s, c = (helper(repo, role) for role in ("primary", "secondary", "coherence"))
    original, mp0 = frozen_stock_inputs(repo, image_id, image, c)
    cty = c.zip1(original["CTY"])[0]
    logical = c.zip1(original["PDX"])[0]
    identity = logical[48:64]
    need(any(identity) and identity == cty[48:64] == mp0[1][48:64], "stock PDX/CTY/MP0 edition mismatch")
    bounds, cities, cats, counts = stock_plan(p, s, logical, cty)
    rebuilt = logical[:PREFIX] + compile_body(p, s, bounds, cities, cats)
    need(rebuilt == logical, "global writer failed byte equality to original logical PDX")
    packed = pack_zip1(rebuilt)
    a = crosscheck(p, s, packed, logical, cty, c)
    pages = matched_pages(original["PDX"], packed)
    checks = {}
    if negatives:
        # The prior generic writer's old dyall//dy+1 may be wrong even on
        # genuine original extents. Persist only the aggregate observation.
        checks["old_plus_one_boundary_counterexamples"] = counts["exact_extent_divisions"]
        # Endian/rebase contrast: change first bucket payload offset from zero
        # to a file-relative address. Independent body reader must reject it.
        i1, d1 = HEAD.unpack_from(rebuilt, PREFIX)[9], HEAD.unpack_from(rebuilt, PREFIX)[11]
        changed = bytearray(rebuilt)
        changed[i1 + 8 : i1 + 12] = d1.to_bytes(4, "big")
        checks["file_relative_primary_offset_rejected"] = rejected(
            lambda: tuple(s.original_categories(bytes(changed)))
        )
        # A duplicate category ID is not another visible metadata row.
        checks["duplicate_category_rejected"] = rejected(lambda: compile_body(p, s, bounds, cities, (cats[0], cats[0])))
        # Reversing the explicit catalogue order remains a parseable structural
        # deck but does not reproduce the same edition's ordered contract.
        order_changed = logical[:PREFIX] + compile_body(p, s, bounds, cities, cats[::-1])
        need(order_changed != logical, "reordering indistinguishable")
        checks["reordered_categories_not_same_edition_bytes"] = True
        checks["primary_alone_cannot_reproduce_secondary"] = counts["secondary_only_exact_rows"] > 0
    if out_dir is not None:
        # Only actually identical originals are ever written. No external or
        # production path is selected, no OEM identity is minted or copied to author.
        need(packed == original["PDX"], "physical bytes differ; cannot emit exact original proof file")
        need(out_dir.name.endswith(ORIGINAL_SUFFIX) and not out_dir.is_symlink(),
             "exact original private detached output suffix required")
        out_dir.mkdir(mode=0o700, exist_ok=False)
        with (out_dir / f"{image_id}.NON_DRIVABLE.zip1lab").open("xb") as f:
            f.write(packed)
    return {
        "cd": image_id,
        "input": {
            "original_iso_sha256": c.PIN_ISOS[image_id],
            "mp0_sha256": mp0[0],
            "cty_physical_sha256": sha(original["CTY"]),
            "cty_logical_sha256": sha(cty),
            "pdx_physical_sha256": sha(original["PDX"]),
            "pdx_logical_sha256": sha(logical),
        },
        "rebuilt_sha256": {"physical": sha(packed), "logical": sha(rebuilt)},
        "original_logical_exact": True,
        "original_physical_exact": packed == original["PDX"],
        "rebuilt_bytes": {"logical": len(rebuilt), "physical": len(packed)},
        "inputs_and_catalogue": {"city_ordinals": cities, "categories": len(cats), **counts},
        "physical_page_comparison": pages,
        "independent_readback": a,
        "negative_controls": checks,
    }


def arguments():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--repo", required=True, type=Path)
    arg.add_argument("--original", required=True, action="append", metavar="CD=ORIGINAL_ISO")
    arg.add_argument("--negative-7184", action="store_true", help="mutate only local in-memory BNL decks")
    arg.add_argument("--private-output", type=Path, help="single exact original in fresh .NON_DRIVABLE.original-pdx")
    return arg.parse_args()


def main():
    cli = arguments()
    try:
        specs = [x.split("=", 1) for x in cli.original]
        ids = [x[0] for x in specs]
        need(all(len(x) == 2 and x[0] in ID_ORDER and x[1] for x in specs) and
             len(ids) == len(set(ids)), "assign unique known original IDs")
        need(cli.private_output is None or len(ids) == 1, "one original per private directory")
        receipts = [
            replay(cli.repo, i, Path(path), negatives=cli.negative_7184 and i == "7184", out_dir=cli.private_output)
            for i, path in sorted(specs)
        ]
        print(json_bytes({
            "schema": "omega010-pdx-global-envelope-roundtrip-v1",
            "previous_stage": BASE,
            "release": "NO_GO",
            "input_policy": "ordered category and both row memberships are original reviewed inputs, never inferred",
            "native_provider_executed": False,
            "authored_pdx_emitted": False,
            "opaque_header_preserved_original_replay_only": True,
            "originals": receipts,
        }).decode("ascii"), end="")
    except (ValueError, OSError, OverflowError) as e:
        raise SystemExit(f"PDX010 rejected: {e}") from e


if __name__ == "__main__":
    main()
