"""Build logical bodies from externally adjudicated selections; never infer menus."""
from dataclasses import dataclass
from struct import pack, unpack_from


@dataclass(frozen=True)
class Entry:
    target: int
    s4: int
    opaque: bytes


@dataclass(frozen=True)
class Implicit:
    word: int


def label(stem, suffix):
    if any(type(s) is not bytes or b'\0' in s for s in (stem, suffix)):
        raise ValueError("invalid label input")
    return (stem + (b' ' + suffix if suffix else b''))[:45]


def bodies(plan, names, owner_head):
    """Return IOF and IL bodies only. Offsets include the external 94-byte header."""
    if len(plan) != len(names) or not plan:
        raise ValueError('RD coverage')
    io, il = bytearray(), bytearray()
    for owner, group in enumerate(plan):
        if isinstance(group, Implicit):
            if type(group.word) is not int or not 32768 <= group.word <= 65535:
                raise ValueError('unverified implicit marker')
            io.extend(pack('<IH', 0, group.word))
            continue
        if not isinstance(group, (tuple, list)) or not 2 <= len(group) < 32768:
            raise ValueError('missing selection or unsupported count')
        io.extend(pack('<IH', 94 + len(il), len(group)))
        seen = {owner}
        for row in group:
            t, k = row.target, row.s4
            if type(t) is not int or t in seen or not 0 <= t < len(plan):
                raise ValueError('RD target')
            if type(k) is not int or not 0 <= k < 2**32 or owner_head(owner, k) is not True:
                raise ValueError('unverified S4 or owner bounds')
            if type(row.opaque) is not bytes or len(row.opaque) != 3:
                raise ValueError('three observed bytes required')
            seen.add(t)
            il.extend(pack('<II', t, k) + row.opaque + label(*names[t]) + b'\0')
    return bytes(io), bytes(il)


def verify(io, il, plan, names, owner_head):
    """Read bodies independently. No output until every reference is checked."""
    if not plan or len(io) != 6*len(plan) or len(names) != len(plan):
        raise ValueError('coverage')
    pos = 0
    for owner, group in enumerate(plan):
        ptr, word = unpack_from('<IH', io, owner*6)
        if ptr == 0:
            if not isinstance(group, Implicit) or word < 32768 or word != group.word:
                raise ValueError('implicit mismatch')
            continue
        if isinstance(group, Implicit) or ptr != 94+pos or not 2 <= word < 32768 or word != len(group):
            raise ValueError('span')
        seen = {owner}
        for expected in group:
            if pos+12 > len(il):
                raise ValueError('truncated')
            t, k = unpack_from('<II', il, pos)
            if t >= len(names) or t in seen or owner_head(owner, k) is not True:
                raise ValueError('domain')
            seen.add(t)
            if Entry(t, k, il[pos+8:pos+11]) != expected:
                raise ValueError('identity or order')
            start = pos + 11
            end = il.index(0, start, start+46)
            stem, suffix = names[t]
            if il[start:end] != b' '.join([stem, suffix] if suffix else [stem])[:45]:
                raise ValueError('label')
            pos = end+1
    if pos != len(il):
        raise ValueError('unowned data')
