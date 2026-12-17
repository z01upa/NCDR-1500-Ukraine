"""Independent H5 output reader for bounded ZIP1 author files."""

import io
from hashlib import sha256
from struct import unpack_from
import zlib

from zip1_extent import inspect_block_span


def _decode(blob, require_metadata):
    """Check physical metadata, then independently read exact logical pages."""
    m = inspect_block_span(io.BytesIO(blob))
    if require_metadata and not m["matches_observed_profile"]:
        raise ValueError("physical metadata mismatch")
    block_bytes, size = unpack_from("<II", blob, 4)
    if block_bytes != 3072 or not 94 <= size <= 4 * 1024 * 1024:
        raise ValueError("outside H5 author bounds")
    out = io.BytesIO()
    cur = int.from_bytes(blob[16:20], "little")
    for i in range(m["blocks"]):
        stop = int.from_bytes(blob[20+i*4:24+i*4], "little")
        expected = min(block_bytes, size - i * block_bytes)
        compressed = blob[cur:stop]
        if len(compressed) == expected:
            raise ValueError("H5 writer must not emit ambiguous equal-sized blocks")
        d = zlib.decompressobj()
        try:
            plain = d.decompress(compressed, expected + 1)
        except zlib.error as exc:
            raise ValueError("invalid compressed stream") from exc
        if not d.eof or d.unused_data or d.unconsumed_tail or len(plain) != expected:
            raise ValueError("compressed stream or logical length differs")
        out.write(plain)
        cur = stop
    if out.tell() != size:
        raise ValueError("logical size differs")
    return out.getvalue(), m


def decode_zip1(blob):
    return _decode(blob, True)


def decode_pinned_legacy_zip1(blob, physical_sha):
    """Read prior known non-drivable outputs, without changing any source member."""
    if sha256(blob).hexdigest() != physical_sha:
        raise ValueError("legacy container differs from receipt")
    return _decode(blob, False)[0]
