"""Rebuild a mixed-mode original IOF/IL pair; no new authored intersections.

Keep the original directed owner/target/S4 and implicit hint decisions. Rebuild
all IOF pointers/counts, TYP-derived label caches and both ZIP1 envelopes. Verify
selected S4 heads from the physical MP0. Never enumerate implicit intersections.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import hashlib
import os
from pathlib import Path
import stat
from struct import Struct, iter_unpack, pack, unpack_from
import zlib

from pdx_pack_010 import (BASE, ID_ORDER, MAX_BYTES, helper, json_bytes, matched_pages, need,
                          pack_zip1, rejected, sha)

ROW = Struct("<IH")
HEAD = Struct("<HII")
S4_KEY_WIDTH = 1 << 12
U32 = 2**32 - 1


def header(blob, expected):
    need(len(blob) >= 94, "short resource")
    t, n, extent = HEAD.unpack_from(blob, 84)
    need(t == expected, "wrong typed header")
    return n, extent


def io_metadata(io, il, nroads):
    n, extent = header(io, 21)
    records, body = header(il, 20)
    need(n == nroads and len(io) == 94 + 6 * n and extent == len(io) - 94, "IOF owner domain")
    need(body == len(il) - 94 and 0 < records <= body // 12, "IL record count or extent")
    return records


def source_decisions(io, il, nroads):
    """Supply actual selected addresses/head keys and hints, never IL offsets to writer."""
    rows = io_metadata(io, il, nroads)
    at = 94
    examined = 0
    for owner, (off, value) in enumerate(ROW.iter_unpack(memoryview(io)[94:])):
        if not off:
            need((value & 0xC000) == 0x8000, "unestablished implicit mode")
            yield owner, value & 0x3FFF, ()
            continue
        need(off == at and 2 <= value < 0x4000, "invalid original explicit list")
        entries = []
        seen = set()
        for _ in range(value):
            need(at + 12 <= len(il), "truncated original IL row")
            target, key = unpack_from("<II", il, at)
            need(0 <= target < nroads and target != owner and target not in seen, "duplicate/invalid target RD")
            seen.add(target)
            q = il.find(b"\0", at+11, min(at+57, len(il)))
            need(q > at+11, "bad bounded IL name")
            # The literal stock metadata remains an input even when it is
            # all zero; no semantic meaning is assigned to these three bytes.
            entries.append((target, key, il[at+8:at+11]))
            examined += 1
            at = q + 1
        yield owner, None, tuple(entries)
    need(at == len(il) and examined == rows, "trailing original IL or wrong logical record count")


def build_tables(rd, typ, decisions):
    """Return 84-byte-headerless IOF/IL tails and individual exact S4 demands."""
    roads, rd_extent = header(rd, 4)
    types, typ_extent = header(typ, 1)
    need(roads > 0 and rd_extent == len(rd) == 94+60*roads and
         types > 0 and typ_extent == len(typ) == 94+54*types,
         "RD/TYP table bounds")
    need(rd[:84] == typ[:84], "the RD and TYP edition prefixes differ")
    names = [typ[107+54*i:148+54*i].split(b"\0", 1)[0] for i in range(types)]

    @lru_cache(maxsize=100_000)
    def label(target):
        p = 94 + 60 * target
        token = unpack_from("<H", rd, p+5)[0]
        stem = rd[p+24:p+60].split(b"\0", 1)[0]
        need(0 <= token < types and stem, "invalid known RD/TYP label input")
        suffix = names[token]
        full = stem+b" "+suffix if suffix else stem
        return full[:45], len(full) > 45

    io, il = bytearray(), bytearray()
    tally = Counter()
    anchors = defaultdict(set)
    first = None
    count = 0
    for owner, hint, entries in decisions:
        need(type(owner) is int and owner == count < roads, "need complete ordered RD owner domain")
        need(type(entries) is tuple, "ambiguous explicit review scope")
        count += 1
        if hint is not None:
            need(type(hint) is int and 0 <= hint <= 0x3FFF and not entries,
                 "implicit means exact reviewed stock hint, not an authored list")
            io.extend(ROW.pack(0, 0x8000 | hint))
            tally["implicit_owners"] += 1
            tally["implicit_nonzero_hint"] += hint != 0
            continue
        need(2 <= len(entries) < 0x4000, "explicit review must be complete, not empty")
        io.extend(ROW.pack(94 + len(il), len(entries)))
        tally["explicit_owners"] += 1
        seen = set()
        previous = None
        for target, s4, metadata in entries:
            need(type(target) is int and 0 <= target < roads and target != owner and target not in seen
                 and type(s4) is int and 0 <= s4 <= U32 and type(metadata) is bytes and len(metadata) == 3,
                 "invalid reviewed explicit row")
            seen.add(target)
            p, k = divmod(s4, S4_KEY_WIDTH)
            anchors[p].add(k)
            text, clipped = label(target)
            tally["explicit_rows"] += 1
            tally["label_clipped_45"] += clipped
            tally["metadata_all_zero"] += not any(metadata)
            tally["raw_byte_order_descents_preserved"] += previous is not None and previous > text
            previous = text
            wire = pack("<II", target, s4) + metadata + text + b"\0"
            need(len(il) + len(wire) <= MAX_BYTES - 94, "bounded IL payload limit")
            if first is None:
                first = wire
            il.extend(wire)
    need(count == roads and tally["explicit_rows"] > 0 and len(io) == 6 * roads and len(io) <= MAX_BYTES - 94,
         "not a complete reviewed stock pair")
    return (
        HEAD.pack(21, roads, len(io)) + io,
        HEAD.pack(20, tally["explicit_rows"], len(il)) + il,
        dict(tally), dict(anchors), first,
    )


def verify_physical_heads(f, start, extent, anchors):
    """Different domain from S5: unpack just selected original MP0 parcel spans."""
    f.seek(start)
    prefix = f.read(114)
    n, = unpack_from("<I", prefix, 86)
    need(prefix[:13] == b"(*$SIEMENS&^)" and 0 < n <= 65535 and
         unpack_from("<H", prefix, 112)[0] == n and 114+28*n <= extent and anchors
         and max(anchors) < n, "MP0 graph catalogue mismatch")
    kept = 0
    for p, wanted in sorted(anchors.items()):
        f.seek(start+114+24*p)
        pos, logical, physical = unpack_from("<IHH", f.read(24), 16)
        need(114+24*n <= pos and 0 < physical <= logical <= 65535 and
             46 <= logical and pos+physical <= extent, "MP0 selected parcel extent")
        f.seek(start+pos)
        payload = f.read(physical)
        need(len(payload) == physical, "truncated MP0 parcel")
        if logical != physical:
            obj = zlib.decompressobj()
            payload = obj.decompress(payload, logical+1)
            need(len(payload) == logical and obj.eof and not obj.unused_data and not obj.unconsumed_tail,
                 "invalid parcel DEFLATE")
        offset, slots, e5 = unpack_from("<HHH", payload, 16)
        need(46 <= offset <= e5 <= len(payload) and e5-offset == 10*slots, "MP0 S4 stride")
        actual = set()
        k = 0
        while k < slots:
            degree = payload[offset + 10*k] & 15
            need(1 <= degree <= 8, "invalid S4 head degree")
            actual.add(k)
            k += 1 + (degree >= 5)
        need(k == slots and wanted <= actual, "selected IL link does not address a real S4 head")
        kept += len(wanted)
    return {"mp0_parcels": n, "parcels_with_selected_heads": len(anchors), "distinct_exact_s4_heads": kept}


def independent_readback(c, wrapped, old_logical, nr):
    io, il = tuple(c.zip1(x)[0] for x in wrapped)
    need((io, il) == old_logical, "independent ZIP1 pair readback differs")
    expected = io_metadata(io, il, nr)
    offset = 94
    rows = 0
    # Independent pointer-domain loop; does not use the planning/writer objects.
    for k in range(nr):
        q, n = unpack_from("<IH", io, 94 + k*6)
        if not q:
            need((n & 0xC000) == 0x8000, "readback hint mode")
            continue
        need(q == offset and 1 < n < 0x4000, "readback pointer or explicit count")
        for _ in range(n):
            dest = int.from_bytes(il[offset:offset+4], "little")
            need(dest < nr and dest != k, "readback target outside RD")
            offset = il.index(0, offset+11, min(offset+57, len(il))) + 1
            rows += 1
    need(rows == expected and offset == len(il), "readback IL extent")
    return rows


def replay(repo, cd, source, *, controls=False):
    need(cd in ID_ORDER, "bespoke maps and maintenance media not accepted")
    c = helper(repo, "coherence")
    h = c.helpers(repo)
    fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 64*2048 < st.st_size <= 1 << 30, "invalid original extent")
        need(hashlib.file_digest(f, "sha256").hexdigest() == c.PIN_ISOS[cd], "original ISO pin mismatch")
        extents = c.directories(f, h, st.st_size)

        def locate(role):
            hits = [x for name, x in extents.items() if name.endswith("." + role)]
            need(len(hits) == 1 and not hits[0][2], "absent or ambiguous " + role)
            start, size, _ = hits[0]
            cap = (512 << 20) if role == "MP0" else MAX_BYTES
            need(94 <= size <= cap, "invalid " + role + " extent")
            return start, size

        raw = {}
        for role in ("RD", "TYP", "IOF", "IL"):
            x, m = locate(role)
            raw[role] = h.at(f, x, m, st.st_size)
        rd = raw["RD"]
        need(rd[:4] != b"zip\1" and all(raw[r][:4] == b"zip\1" for r in ("TYP", "IOF", "IL")),
             "unestablished stock wiring")
        typ, io, il = (c.zip1(raw[r])[0] for r in ("TYP", "IOF", "IL"))
        start, m = locate("MP0")
        head = h.at(f, start, 114, st.st_size)
        need(rd[:84] == typ[:84] == io[:84] == il[:84] and rd[48:64] == head[48:64],
             "stock MP0/RD/TYP/IOF/IL edition mixture")
        nr, _ = header(rd, 4)
        p, q, stats, anchors, first = build_tables(rd, typ, source_decisions(io, il, nr))
        rebuilt = rd[:84] + p, rd[:84] + q
        need(rebuilt == (io, il), "whole original IOF/IL logical bytes differ")
        anchor_proof = verify_physical_heads(f, start, m, anchors)
        end = os.fstat(f.fileno())
        need((st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
             (end.st_size, end.st_mtime_ns, end.st_ctime_ns), "original changed during read")
    packed = tuple(pack_zip1(x) for x in rebuilt)
    readback = independent_readback(c, packed, (io, il), nr)
    neg = {}
    if controls:
        offset = 94 + next(j for j, (p,_) in enumerate(ROW.iter_unpack(memoryview(io)[94:])) if p) * ROW.size
        mutant = io[:offset] + pack("<I", 95) + io[offset+4:]
        neg["one_byte_offset_shift_rejected"] = rejected(lambda: tuple(source_decisions(mutant, il, nr)))
        neg["duplicate_target_rejected"] = rejected(
            lambda: build_tables(rd, typ, [(0, None, ((1,0,b"abc"), (1,0,b"abc")))])
        )
        neg["author_typed_target_no_original_implicit_hint_rejected"] = rejected(
            lambda: build_tables(rd, typ, [(0, None, ())])
        )
        foreign = typ[:48] + b"UNKNOWN\0" + typ[56:]
        neg["different_typ_edition_rejected"] = rejected(
            lambda: build_tables(rd, foreign, source_decisions(io, il, nr))
        )
    secs = ("IOF", "IL")
    return {
        "cd": cd, "iso_sha256": c.PIN_ISOS[cd], "rd_sha256": sha(rd),
        "typ_physical_sha256": sha(raw["TYP"]), "typ_logical_sha256": sha(typ),
        "counts": stats, "independently_read_explicit_rows": readback, "s4_verification": anchor_proof,
        "first_compiled_row_sha256": sha(first), "negatives": neg,
        "sections": {
            r: {
                "logical_sha256": sha(o), "rebuilt_logical_matches": True,
                "original_physical_sha256": sha(raw[r]), "rebuilt_physical_sha256": sha(x),
                "rebuilt_physical_matches": raw[r] == x,
                "bytes": {"logical": len(o), "original_physical": len(raw[r]), "rebuilt_physical": len(x)},
                "pages": matched_pages(raw[r], x),
            }
            for r, o, x in zip(secs, (io, il), packed, strict=True)
        },
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--original", metavar="CD=ORIGINAL_ISO", action="append", required=True)
    p.add_argument("--negative-7184", action="store_true")
    a = p.parse_args()
    try:
        pairs = tuple(x.split("=", 1) for x in a.original)
        ids = [x[0] for x in pairs]
        need(len(ids) == len(set(ids)) and all(len(x) == 2 and x[0] in ID_ORDER and x[1] for x in pairs),
             "assign unique original IDs")
        results = [replay(a.repo, cd, Path(path), controls=a.negative_7184 and cd == "7184")
                   for cd, path in sorted(pairs)]
    except (ValueError, OverflowError, OSError) as exc:
        raise SystemExit(f"IL/IOF010 rejected: {exc}") from exc
    print(json_bytes({
        "schema": "omega010-original-dual-resource-envelope-rebuild-v1",
        "base": BASE, "release": "NO_GO", "native_provider_executed": False,
        "author_iof_il_emitted": False,
        "membership_or_implicit_semantics_inferred": False,
        "input_scope": "verified stock opaque bytes, directed membership/head, order and implicit hints",
        "originals": results,
    }).decode("ascii"), end="")


if __name__ == "__main__":
    main()
