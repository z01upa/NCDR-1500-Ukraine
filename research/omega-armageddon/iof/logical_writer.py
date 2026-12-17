"""Deterministic explicit-only IOF/IL logical writer. No implicit generation."""
from struct import unpack_from
if __package__:
    from .explicit_rebuild import rebuild_from_observed
    from .header_pair import assemble_lab, verify_pair
else:
    from explicit_rebuild import rebuild_from_observed
    from header_pair import assemble_lab, verify_pair


def write_logical_pair(old, new, old_bytes, new_bytes, old_pair, old_pins,
                       old_position, new_typ, new_typ_digest, new_position, reviewed):
    """Return both independently verified streams or raise without emitting bytes."""
    old_mp0, old_rd = map(bytes, old_bytes)
    new_mp0, new_rd = map(bytes, new_bytes)
    old_typ, old_io, old_il = map(bytes, old_pair)
    new_typ = bytes(new_typ)
    reviewed = tuple(reviewed)
    for rd, typ in ((old_rd, old_typ), (new_rd, new_typ)):
        if min(len(rd), len(typ)) < 94 or rd[:84] != typ[:84]:
            raise ValueError('TYP does not belong to RD edition')
    body_io, body_il = rebuild_from_observed(
        old, new, (old_mp0, old_rd), (new_mp0, new_rd), (old_typ, old_io, old_il),
        old_pins, old_position, new_typ, new_typ_digest, new_position, reviewed)
    io, il = assemble_lab(new_rd, new_typ, body_io, body_il, len(reviewed), new_position)
    owners, explicit, rows = verify_pair(new_rd, new_typ, io, il, new_position)
    if (owners, explicit, rows) != (unpack_from('<I', new_rd, 86)[0], len(new.roads), len(reviewed)):
        raise ValueError('new owner domain or independently decoded record coverage')
    return io, il
