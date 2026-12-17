"""Read one independently pinned logical RD/IOF descriptor, not a menu result."""
from dataclasses import dataclass
from hashlib import sha256
from struct import unpack_from


@dataclass(frozen=True)
class ExplicitOwner:
    owner: int
    offset: int
    represented_rows: int


@dataclass(frozen=True)
class ImplicitOwner:
    owner: int
    raw_word: int


def pinned_owner(rd, io, owner, *, rd_sha256, io_sha256):
    if (sha256(rd).hexdigest(), sha256(io).hexdigest()) != (rd_sha256, io_sha256):
        raise ValueError('wrong RD/IOF revision')
    if min(len(rd), len(io)) < 94 or rd[:84] != io[:84]:
        raise ValueError('RD/IOF header binding')
    count = unpack_from('<I', rd, 86)[0]
    if (len(rd) != 94+60*count or len(io) != 94+6*count
            or unpack_from('<HII', io, 84) != (21,count,6*count)):
        raise ValueError('RD/IOF exact extent')
    if type(owner) is not int or not 0 <= owner < count:
        raise ValueError('RD owner outside domain')
    ptr, word = unpack_from('<IH', io, 94+6*owner)
    if ptr == 0 and word & 0x8000:
        return ImplicitOwner(owner, word)
    if ptr >= 94 and 2 <= word < 0x8000:
        return ExplicitOwner(owner, ptr, word)
    raise ValueError('unsupported IOF storage descriptor')
