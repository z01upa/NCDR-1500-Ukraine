"""Rebind explicit IOF/IL reference candidates, not menu inclusion decisions."""
from dataclasses import dataclass
from hashlib import sha256


@dataclass(frozen=True)
class Snapshot:
    # Hashes independently pinned, not obtained from the bytes supplied to the gate.
    mp0: str
    rd: str
    # Stable source identities independently joined to decoded ordinals/packed keys.
    roads: tuple
    heads: tuple
    # Directed observed owner / target / physical head records from the adapter.
    references: frozenset


@dataclass(frozen=True)
class Row:
    owner: int
    target: int
    head: int


def domain(pairs, limit):
    by_id, by_index = {}, {}
    for uid, index in pairs:
        if (type(uid) is not str or not uid or uid in by_id or
                type(index) is not int or not 0 <= index < limit or index in by_index):
            raise ValueError('ambiguous physical identity')
        by_id[uid], by_index[index] = index, uid
    return by_id, by_index


def rebind(old, new, old_bytes, new_bytes, row):
    for snap, (mp0, rd) in ((old, old_bytes), (new, new_bytes)):
        if (snap.mp0, snap.rd) != (sha256(mp0).hexdigest(), sha256(rd).hexdigest()):
            raise ValueError('revision mismatch')
    _, old_roads = domain(old.roads, 2**32)
    _, old_heads = domain(old.heads, 2**32)
    new_roads, _ = domain(new.roads, 2**32)
    new_heads, _ = domain(new.heads, 2**32)
    if type(row) is not Row or any(type(x) is not int for x in (row.owner, row.target, row.head)):
        raise ValueError('explicit row required')
    if row.owner == row.target or row not in old.references:
        raise ValueError('unverified old directed reference')
    try:
        a, b, n = old_roads[row.owner], old_roads[row.target], old_heads[row.head]
        next_row = Row(new_roads[a], new_roads[b], new_heads[n])
    except KeyError as exc:
        raise ValueError('missing stable source identity') from exc
    if next_row not in new.references:
        raise ValueError('unverified new directed reference')
    return next_row
