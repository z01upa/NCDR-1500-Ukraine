#!/usr/bin/env python3
"""Independently audit the ordinary container of an OMEGA 018 held MP0."""
from dataclasses import dataclass
import zlib

HEADER = 114
MAX_PAGES = 16
MAX_PAGE = 16_384
MAX_BLOB = HEADER + (28 + MAX_PAGE) * MAX_PAGES


def need(ok, why):
    if not ok:
        raise ValueError(why)


def read_number(data, at, length, *, signed=False):
    need(0 <= at <= len(data)-length, "short ordinary integral field")
    return int.from_bytes(data[at:at+length], "little", signed=signed)


def rectangle(data, at):
    rect = tuple(read_number(data, at+i, 4, signed=True) for i in (0, 4, 8, 12))
    a, b, c, d = rect
    need(-18_000_000 <= a <= c <= 18_000_000 and -9_000_000 <= b <= d <= 9_000_000,
         "invalid ordinary catalogue rectangle")
    return rect


def inflate(raw, size):
    if len(raw) == size:
        return raw
    decoder = zlib.decompressobj()
    try:
        data = decoder.decompress(raw, size+1)
    except zlib.error as exc:
        raise ValueError("invalid ordinary zlib stream") from exc
    need(len(data) == size and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
         "ordinary zlib stream extent/termination")
    return data


def contains(box, point):
    x, y = point
    w, s, e, n = box
    return w <= x <= e and s <= y <= n


def geometrical_lookup(boxes, root, xy):
    """Return ordinary hits using the historical one-sided heap pruning rule."""
    if not contains(root, xy):
        return ()
    hits, todo = [], [(0, 0, root)]
    while todo:
        i, depth, window = todo.pop()
        if i >= len(boxes) or not contains(window, xy):
            continue
        box = boxes[i]
        if contains(box, xy):
            hits.append(i)
        left, right = list(window), list(window)
        k = depth % 4
        if k < 2:
            right[k] = max(window[k], box[k])
        else:
            left[k] = min(window[k], box[k])
        todo.extend(((2*i+2, depth+1, tuple(right)), (2*i+1, depth+1, tuple(left))))
    return tuple(sorted(hits))


def check_spatial(boxes, root):
    """Prove all ancestor windows contain their complete descendant rectangles."""
    w, s, e, n = root
    need((w, s, e, n) == (min(b[0] for b in boxes), min(b[1] for b in boxes),
                          max(b[2] for b in boxes), max(b[3] for b in boxes)),
         "ordinary root is not the decoded parcel envelope")
    queue = [(0, 0, root)]
    seen = 0
    while queue:
        i, depth, win = queue.pop()
        if i >= len(boxes):
            continue
        box = boxes[i]
        a, b, c, d = box
        need(contains(win, (a, b)) and contains(win, (c, d)),
             "ordinary catalogue one-sided split excludes a descendant")
        need(not any(max(a,r[0]) <= min(c,r[2]) and max(b,r[1]) <= min(d,r[3])
                     for r in boxes[:i]), "overlapping held catalogue rectangles")
        seen += 1
        k = depth % 4
        left, right = list(win), list(win)
        if k < 2:
            right[k] = max(win[k], box[k])
        else:
            left[k] = min(win[k], box[k])
        queue.extend(((2*i+1, depth+1, tuple(left)), (2*i+2, depth+1, tuple(right))))
    need(seen == len(boxes), "directory contains unreachable rows")


@dataclass(frozen=True)
class Row:
    ordinal: int
    bounds: tuple
    start: int
    logical_size: int
    stored_size: int
    raw: bytes


@dataclass(frozen=True)
class Wire:
    root: tuple
    rows: tuple
    extent: int

    def lookup(self, xy):
        return geometrical_lookup(tuple(r.bounds for r in self.rows), self.root, xy)


def read_wire(data, page_reader):
    """Decode offsets, extent, root, neutral trailer and each ordinary page independently."""
    need(type(data) is bytes and HEADER <= len(data) <= MAX_BLOB and
         data[:16] == b"NON-DRIVABLE".ljust(16, b"\0") and
         data[16:32] == b"FICT-MAP017".ljust(16, b"\0") and
         data[64:86] == b"NO-OEM-VERSION".ljust(22, b"\0"),
         "wrong held MP0 envelope, not a supported laboratory profile")
    n = read_number(data, 86, 4)
    extent = read_number(data, 90, 4)
    top = rectangle(data, 94)
    start = HEADER + n*28
    need(2 <= n <= MAX_PAGES and n == read_number(data, 112, 2) and
         start < len(data) and len(data)-start == extent and data[110:112] == b"\0\0",
         "ordinary count/root/extent mismatch")
    need(not any(data[HEADER+24*n:start]), "unsupported auxiliary catalogue field")
    rows = []
    for i in range(n):
        j = HEADER + 24*i
        rect = rectangle(data, j)
        off = read_number(data, j+16, 4)
        size = read_number(data, j+20, 2)
        count = read_number(data, j+22, 2)
        need(46 <= size <= MAX_PAGE and 0 < count <= size and off == start
             and off+count <= len(data), "ordinary parcel extent/gap or alias")
        raw = inflate(data[off:off+count], size)
        page = page_reader(raw)
        x, y = zip(*[(q[0],q[1]) for q in page.local])
        need(rect == (min(x),min(y),max(x),max(y)), "catalogue rectangle differs from local S0")
        rows.append(Row(i, rect, off, size, count, raw))
        start += count
    need(start == len(data), "ordinary trailing/unowned bytes")
    check_spatial(tuple(r.bounds for r in rows), top)
    return Wire(top, tuple(rows), extent)
