"""Read-only S8 subset. The packed address word is opaque, not a destination."""
from struct import unpack_from
from typing import NamedTuple


class Row(NamedTuple):
    edge: int
    rd: int
    word: int


def read(parcel, rd_count, iof_count):
    """Require the caller to obtain aligned domain sizes from the same revision."""
    if not all(type(n) is int and 0 < n <= 2**32 for n in (rd_count, iof_count)):
        raise ValueError("unbound reference domain")
    if not 46 <= len(parcel) <= 65535:
        raise ValueError("parcel length")
    offsets, counts = zip(*(unpack_from('<HH', parcel, 4*i) for i in range(11)))
    if (offsets[0] != 46 or tuple(sorted(offsets)) != offsets or
            offsets[-1] + unpack_from('<H', parcel, 44)[0] != len(parcel)):
        raise ValueError("directory")
    for i, width in ((5,14), (8,11)):
        if offsets[i+1] - offsets[i] != counts[i]*width:
            raise ValueError("extent")
    out = []
    for pos in range(offsets[8], offsets[9], 11):
        edge = int.from_bytes(parcel[pos:pos+2], 'little')
        rd = int.from_bytes(parcel[pos+3:pos+7], 'little')
        word = int.from_bytes(parcel[pos+7:pos+11], 'little')
        if edge >= counts[5] or rd >= min(rd_count, iof_count):
            raise ValueError("reference")
        if parcel[pos+2] != 0 or word < 65536:
            raise ValueError("outside observed stock subset")
        out.append(Row(edge, rd, word))
    return tuple(out)
