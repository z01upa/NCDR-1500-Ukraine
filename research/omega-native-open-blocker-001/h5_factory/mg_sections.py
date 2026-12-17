"""Compile and inspect detached MG catalogue and stream bytes only."""

from hashlib import sha256
import re
import struct
import zlib

HEX = re.compile(r"[0-9a-f]{64}")


def encode_fragment(level, revision, ordered_ids, physical_ids, approvals, payloads):
    """Explicit maps hold (revision SHA, signed bbox, raw payload SHA)."""
    if type(level) is not int or level not in (2, 3, 4):
        raise ValueError("bad level")
    if not isinstance(revision, str) or not HEX.fullmatch(revision):
        raise ValueError("bad revision")
    ids, physical = tuple(ordered_ids), tuple(physical_ids)
    if not 0 < len(ids) <= 65535 or any(not isinstance(k, str) or not k for k in ids):
        raise ValueError("bad directory IDs")
    if len(set(ids)) != len(ids) or len(physical) != len(ids) or set(physical) != set(ids):
        raise ValueError("bad physical permutation")
    if set(approvals) != set(ids) or set(payloads) != set(ids):
        raise ValueError("bad provenance scope")
    boxes, packed = {}, {}
    for k in ids:
        rev, bbox, digest = approvals[k]
        if rev != revision or not isinstance(digest, str) or not HEX.fullmatch(digest):
            raise ValueError("stale or invalid provenance")
        bbox = tuple(bbox)
        if len(bbox) != 4 or any(type(v) is not int or not -(1<<31) <= v < 1<<31 for v in bbox):
            raise ValueError("bad bounds")
        if bbox[0] > bbox[2] or bbox[1] > bbox[3]:
            raise ValueError("reversed bounds")
        raw = payloads[k]
        if type(raw) is not bytes or not 46 <= len(raw) <= 65535 or raw[:2] != b"\x2e\0":
            raise ValueError("bad parcel framing")
        if sha256(raw).hexdigest() != digest:
            raise ValueError("digest mismatch")
        boxes[k], packed[k] = bbox, zlib.compress(raw, 9)
        if len(packed[k]) > 65535:
            raise ValueError("stored length overflow")
    total = sum(map(len, packed.values()))
    off = 114 + 28 * len(ids)
    if off + total >= 1 << 32:
        raise ValueError("offset overflow")
    offsets = {}
    for k in physical:
        offsets[k] = off
        off += len(packed[k])
    body = b"".join((
        b"".join(struct.pack("<iiii", *boxes[k]) for k in ids),
        b"".join(struct.pack("<IHH", offsets[k], len(payloads[k]), len(packed[k])) for k in ids),
        bytes(4 * len(ids)),
        b"".join(packed[k] for k in physical),
    ))
    return body, {
        "scope": "MG_FRAGMENT_LAB_ONLY",
        "revision_sha256": revision,
        "level": level,
        "directory_ids": ids,
        "physical_ids": physical,
        "physical_payload_bytes": total,
        "fragment_sha256": sha256(body).hexdigest(),
        "zlib_version": zlib.ZLIB_RUNTIME_VERSION,
    }


def inspect_fragment(body, parcel_count):
    """Read independent physical extents, returning ordered raw digests only."""
    if type(parcel_count) is not int or not 1 <= parcel_count <= 65535:
        raise ValueError("bad count")
    n = parcel_count
    begin = 28*n
    if len(body) <= begin or any(body[24*n:begin]):
        raise ValueError("bad reserved words or no payload")
    rows, spans = [], []
    for i in range(n):
        bbox = tuple(int.from_bytes(body[16*i+4*j:16*i+4*j+4],"little",signed=True)
                     for j in range(4))
        pos = 16*n+8*i
        start = int.from_bytes(body[pos:pos+4],"little")-114
        want = int.from_bytes(body[pos+4:pos+6],"little")
        size = int.from_bytes(body[pos+6:pos+8],"little")
        if bbox[0]>bbox[2] or bbox[1]>bbox[3] or not (start>=begin and 0<size<=len(body)-start and want>=46):
            raise ValueError("invalid extent")
        spans.append((start,start+size,i))
        d = zlib.decompressobj()
        try:
            raw = d.decompress(body[start:start+size],want+1)
        except zlib.error as exc:
            raise ValueError("bad parcel stream") from exc
        if not d.eof or d.unused_data or d.unconsumed_tail or len(raw)!=want or raw[:2]!=b"\x2e\0":
            raise ValueError("not exact stream")
        rows.append((bbox,sha256(raw).hexdigest()))
    pos, physical = begin, []
    for start,end,i in sorted(spans):
        if start!=pos:
            raise ValueError("gap or overlap")
        pos = end
        physical.append(i)
    if pos!=len(body):
        raise ValueError("trailing bytes")
    return tuple(rows),tuple(physical)
