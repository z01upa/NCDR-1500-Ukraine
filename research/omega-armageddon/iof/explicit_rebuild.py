"""Strict explicit-only IOF/IL logical-pair rebuild using reviewed relationships.

Dependencies: existing explicit.py (writer + plan verifier), audit.py (independent
reader), and rebind.py (revision-stamped Snapshot and Row). Headers have to come
from an independently confirmed destination container; this does not emit one.
"""
from hashlib import sha256
from struct import unpack_from

if __package__:
    from .audit import audit
    from .explicit import Entry, bodies, verify
    from .rebind import Row, domain
else:
    from audit import audit
    from explicit import Entry, bodies, verify
    from rebind import Row, domain


def rebuild(old, new, old_bytes, new_bytes, typ, typ_digest, reviewed, position):
    """reviewed = ordered (old Row, acknowledged three literal bytes) pairs.

    The adapter must independently supply directed relationships, stable source
    IDs and physical positions; it must not use equality of quantized coordinates
    as evidence of identity. Eighty-or-more percent coverage is not a pass:
    every RD owner must have a complete reviewed explicit list in the new revision.
    """
    for snap, (mp0, rd) in ((old, old_bytes), (new, new_bytes)):
        if (snap.mp0, snap.rd) != (sha256(mp0).hexdigest(), sha256(rd).hexdigest()):
            raise ValueError('revision mismatch')
    rd = new_bytes[1]
    if sha256(typ).hexdigest() != typ_digest or min(len(rd), len(typ)) < 94:
        raise ValueError('TYP revision/header')
    n, nt = (unpack_from('<I', resource, 86)[0] for resource in (rd, typ))
    if not n or len(rd) != 94+60*n or len(typ) != 94+54*nt:
        raise ValueError('RD/TYP domain')
    _, roads_old = domain(old.roads, 2**32)
    _, heads_old = domain(old.heads, 2**32)
    roads_new, _ = domain(new.roads, n)
    heads_new, _ = domain(new.heads, 2**32)
    names, bounds, groups = [], [], [[] for _ in range(n)]
    for i in range(n):
        base = 94 + 60*i
        x, y, w, h = unpack_from('<4i', rd, base+8)
        bounds.append((min(x,x+w), max(x,x+w), min(y,y+h), max(y,y+h)))
        t = unpack_from('<H', rd, base+5)[0]
        if t >= nt:
            raise ValueError('TYP index')
        names.append((rd[base+24:base+60].split(b'\0',1)[0],
                      bytes(typ[107+54*t:148+54*t]).split(b'\0',1)[0]))
    for row, opaque in reviewed:
        if type(row) is not Row or any(type(v) is not int for v in (row.owner,row.target,row.head)):
            raise ValueError('explicit row required')
        if row.owner == row.target or row not in old.references:
            raise ValueError('unverified old directed reference')
        try:
            remap = Row(roads_new[roads_old[row.owner]], roads_new[roads_old[row.target]], heads_new[heads_old[row.head]])
        except KeyError as exc:
            raise ValueError('missing stable source identity') from exc
        if remap not in new.references:
            raise ValueError('unverified new directed reference')
        groups[remap.owner].append(Entry(remap.target, remap.head, opaque))

    def owner_head(owner, key):
        xy = position(*divmod(key,4096))
        a,b,c,d = bounds[owner]
        return xy is not None and a<=xy[0]<=b and c<=xy[1]<=d
    io, il = bodies(groups, names, owner_head)
    verify(io, il, groups, names, owner_head)
    # Synthetic padding is private to the reader adapter, not an emitted header.
    if audit(rd, typ, bytes(94)+io, bytes(94)+il, position) != (n,n,sum(map(len,groups))):
        raise ValueError('independent read-back coverage')
    return io, il


def rebuild_from_observed(old, new, old_bytes, new_bytes, old_pair,
                          old_pins, old_position, new_typ, new_typ_digest,
                          new_position, reviewed):
    """Pinned explicit migration. Never derives an implicit owner's targets."""
    if __package__:
        from .observed_il import verify_observed_il
    else:
        from observed_il import verify_observed_il
    old_typ, old_io, old_il = old_pair
    verified = verify_observed_il(old, *old_bytes, old_typ, old_io,
                                  old_il, old_pins, old_position, reviewed)
    return rebuild(old, new, old_bytes, new_bytes, new_typ, new_typ_digest,
                   verified, new_position)
