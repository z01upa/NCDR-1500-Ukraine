"""Independent, signed-BE FEA vector codec. No map/render/LOD claims.

Stock leaves 0x1013718..0x1013886 and 0x104B978..0x104B998
make some *intermediate* entries pen-up markers. A display point is not
the absolute point used internally as the delta base. The type195 absolute
point format is a different codec and is not accepted here.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Iterable

MARK = -18_000_000
PEN_UP = (MARK, MARK)
SCREEN_BREAK = (-10_000, -10_000)
MAX_VERTICES = 16_384
START = struct.Struct(">ii")
DELTA = struct.Struct(">hh")


def need(test, issue):
    if not test:
        raise ValueError(issue)


@dataclass(frozen=True)
class Vector:
    absolute: tuple[tuple[int, int], ...]
    display: tuple[tuple[int, int], ...]
    repeated_preceding: tuple[int, ...]
    zero_neighbors_only: tuple[int, ...]


def decode_geometry(wire: bytes, count: int) -> Vector:
    need(type(count) is int and 2 <= count <= MAX_VERTICES, "vertex count outside reviewed vector domain")
    need(len(wire) == START.size + (count - 1) * DELTA.size, "wrong FEA vector extent")
    xy = START.unpack_from(wire)
    deltas = tuple(DELTA.iter_unpack(wire[START.size:]))
    absolute = [xy]
    for dx, dy in deltas:
        xy = xy[0] + dx, xy[1] + dy
        need(all(-2**31 <= t < 2**31 for t in xy), "unsupported int32 wrap in vector")
        absolute.append(xy)
    need(all(MARK not in p for p in absolute), "raw coordinate in marker namespace")
    display = list(absolute)
    dup = []
    surrounded = []
    for i in range(1, count - 1):
        if deltas[i - 1] == (0, 0):
            display[i] = PEN_UP
            dup.append(i)
        elif i >= 2 and deltas[i - 2] == deltas[i] == (0, 0):
            display[i] = PEN_UP
            surrounded.append(i)
    return Vector(tuple(absolute), tuple(display), tuple(dup), tuple(surrounded))


def runs(vertices: Iterable[tuple[int,int]], marker=PEN_UP):
    """Contiguous non-marker runs, including one-vertex runs (not drawn proof)."""
    strokes = []
    part = []
    for v in vertices:
        if v == marker:
            if part:
                strokes.append(tuple(part))
            part = []
        else:
            need(marker[0] not in v and marker[1] not in v, "malformed one-axis marker")
            part.append(v)
    if part:
        strokes.append(tuple(part))
    return tuple(strokes)


def encode_parts(parts: Iterable[Iterable[tuple[int,int]]]) -> bytes:
    """Only exact checked vector bytes; no style, source class or FEA header."""
    given = tuple(tuple(part) for part in parts)
    need(bool(given) and all(len(p) >= 2 for p in given), "each vector part requires two vertices")
    need(sum(map(len, given)) + len(given)-1 <= MAX_VERTICES, "too many vertices")
    pts = []
    for part in given:
        for q in part:
            need(isinstance(q, tuple) and len(q) == 2 and all(type(x) is int for x in q),
                 "coordinate must be a signed integer xy pair")
            need(-17_999_999 <= q[0] <= 18_000_000 and -9_000_000 <= q[1] <= 9_000_000,
                 "point outside supported coordinate domain")
        need(all(a != b for a,b in zip(part, part[1:])), "implicit marker from duplicate real point")
        if pts:
            need(pts[-1] != part[0], "amalgamate touching parts rather than produce ambiguous marker")
            pts.append(pts[-1])
        pts.extend(part)
    out = bytearray(START.pack(*pts[0]))
    for a, b in zip(pts, pts[1:]):
        dx, dy = b[0] - a[0], b[1] - a[1]
        need(-32768 <= dx <= 32767 and -32768 <= dy <= 32767,
             "jump outside proved signed-delta extent")
        out.extend(DELTA.pack(dx, dy))
    need(runs(decode_geometry(out, len(pts)).display) == given,
         "wire cannot represent the requested drawable parts without changing them")
    return bytes(out)
