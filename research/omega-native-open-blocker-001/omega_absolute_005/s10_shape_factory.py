"""Compile an author S10 wire subsection, not a navigable MP0 or a curved S5 policy."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from struct import iter_unpack, pack, unpack_from

MAX_WORD = 65535
MAX_EDGE = 4095


def check(ok, why):
    if not ok:
        raise ValueError(why)


@dataclass(frozen=True)
class Section:
    shaped_ordinals: tuple[int,...]
    wire: bytes


def point(xy):
    check(type(xy) in (list,tuple) and len(xy) == 2 and all(type(v) is int for v in xy),
          "expected exact integer wire coordinates")
    x,y = xy
    check(-18_000_000 <= x <= 18_000_000 and -9_000_000 <= y <= 9_000_000,
          "coordinate outside geographic wire domain")
    return x,y


def encode(shapes, *, bytes_before_s10):
    """Require a contiguous shaped prefix of the local S5 ordinals. Final endpoint remains an S4/S2 reference.

    Only the signed displacements from the start through all interior vertices are
    written. No modulo lift, smoothing, loop contraction, or S5 length synthesis.
    """
    check(type(bytes_before_s10) is int and 46 <= bytes_before_s10 <= MAX_WORD,
          "bad preceding parcel extent")
    check(type(shapes) is dict and all(type(k) is int and 0 <= k <= MAX_EDGE for k in shapes),
          "nonlocal S5 shape key")
    if not shapes:
        return Section((),b"")
    keys = tuple(sorted(shapes))
    check(keys == tuple(range(len(keys))), "S10 requires the shaped S5 prefix; reissue graph keys first")
    count = 2*(len(keys)+1)
    check(bytes_before_s10+count <= MAX_WORD, "parcel has no room for S10 catalogue")
    offsets = [count]
    body = bytearray()
    for k in keys:
        coordinates = shapes[k]
        check(type(coordinates) in (list,tuple) and len(coordinates) >= 3,
              "shaped edge requires at least one interior vertex")
        # Check the extent before deriving/allocating the path.
        required = 4*(len(coordinates)-2)
        check(bytes_before_s10+count+len(body)+required <= MAX_WORD,
              "parcel S10 would exhaust u16 extent; repartition instead")
        xys = tuple(point(p) for p in coordinates)
        check(xys[0] != xys[-1] and all(a!=b for a,b in zip(xys,xys[1:])),
              "coincident or closed shape is outside the qualified writer")
        for a,b in zip(xys[:-2],xys[1:-1],strict=True):
            dx,dy = b[0]-a[0],b[1]-a[1]
            check(-32768 <= dx <= 32767 and -32768 <= dy <= 32767,
                  "S10 signed delta overflow; no wrapped values")
            body += pack("<hh", dx, dy)
        offsets.append(count+len(body))
    result = pack(f"<{len(offsets)}H",*offsets)+body
    return Section(keys,result)


def verify_bounded(wire, shaped_ordinals, ends):
    """Read a detached subsection with actual bound S4/S2 endpoints by local key."""
    keys = tuple(shaped_ordinals)
    check(keys == tuple(range(len(keys))) and all(type(i) is int and 0<=i<=MAX_EDGE for i in keys),
          "invalid shaped-edge order")
    if not keys:
        check(not wire, "extra shape bytes")
        return {}
    header = 2*(len(keys)+1)
    check(header < len(wire) <= MAX_WORD, "S10 subsection extent")
    offsets = [v[0] for v in iter_unpack("<H",wire[:header])]
    check(offsets[0] == header and offsets[-1] == len(wire)
          and all(b > a and (b-a)%4 == 0 for a,b in zip(offsets,offsets[1:])),
          "S10 little-endian offsets do not describe complete shapes")
    shapes = {}
    for i,e in enumerate(keys):
        check(e in ends and len(ends[e]) == 2, "missing ordered S4/S2 anchors")
        start, end = tuple(map(point,ends[e]))
        x,y = start
        out = [start]
        for dx,dy in iter_unpack("<hh",wire[offsets[i]:offsets[i+1]]):
            x,y = x+dx,y+dy
            out.append(point((x,y)))
        out.append(end)
        check(start != end and all(a!=b for a,b in zip(out,out[1:])), "ambiguous decoded shape")
        shapes[e] = tuple(out)
    return shapes


def run(source, output):
    with source.open("rb") as f:
        raw = f.read(1_000_001)
    check(len(raw) <= 1_000_000,"input exceeds detached fixture limit")
    doc = json.loads(raw)
    check(doc.keys() == {"schema","bytes_before_s10","shapes"}
          and doc["schema"] == "mf005-bounded-s10-author-input-v1"
          and type(doc["shapes"]) is list,"wrong detached shape input")
    by_key = {}
    for k,xy in doc["shapes"]:
        check(type(k) is int and k not in by_key,"repeated/nonlocal test edge")
        by_key[k] = xy
    sec = encode(by_key,bytes_before_s10=doc["bytes_before_s10"])
    decoded = verify_bounded(sec.wire,sec.shaped_ordinals,
                             {k:(v[0],v[-1]) for k,v in by_key.items()})
    check({k:tuple(map(tuple,v)) for k,v in by_key.items()} == decoded,"independent readback differs")
    if output is not None:
        check(output.name.endswith(".s10-section-probe") and not output.name.startswith("."),
              "expected an explicitly named detached subsection")
        with output.open("xb") as handle:
            handle.write(sec.wire)
    return {"schema":"mf005-detached-s10-author-subsection-v1","release":"NO_GO",
            "source_sha256":hashlib.sha256(raw).hexdigest(),
            "output_wire_sha256":hashlib.sha256(sec.wire).hexdigest(),
            "wire_bytes":len(sec.wire),"shape_records":len(sec.shaped_ordinals),
            "logical_parcel_extent_after_shape":doc["bytes_before_s10"]+len(sec.wire),
            "stock_native_session":False,"wrote_full_mp0":False,"s5_length_policy_established":False}


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    p.add_argument("--output",type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True,allow_nan=False))
