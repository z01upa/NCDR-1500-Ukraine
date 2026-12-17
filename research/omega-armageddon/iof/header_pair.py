"""Logical 94-byte IOF/IL header checks for a pinned format profile only."""
from struct import pack, unpack_from


def header_checks(rd, io, il):
    """Check binding/count fields; IL record count still needs independent parsing."""
    if min(len(rd), len(io), len(il)) < 94:
        raise ValueError('short header')
    nr = unpack_from('<I', rd, 86)[0]
    if not nr or len(rd) != 94+60*nr:
        raise ValueError('RD extent')
    if io[:84] != rd[:84] or il[:84] != rd[:84]:
        raise ValueError('edition prefix differs from RD')
    ir, n_owner, ib = unpack_from('<HII', io, 84)
    lr, n_list, lb = unpack_from('<HII', il, 84)
    if (ir, lr) != (21,20):
        raise ValueError('resource type code')
    if n_owner != nr or ib != 6*nr or ib != len(io)-94 or lb != len(il)-94:
        raise ValueError('declared body extent or owner count')
    if n_list > lb // 12:
        raise ValueError('impossible IL record count')
    return nr, n_list


def verify_pair(rd, typ, io, il, position):
    if __package__:
        from .audit import audit
    else:
        from audit import audit
    nr, n_list = header_checks(rd, io, il)
    owners, explicit, rows = audit(rd, typ, io, il, position)
    if (owners, rows) != (nr, n_list):
        raise ValueError('decoded IL record count')
    return owners, explicit, rows


def assemble_lab(rd, typ, io_body, il_body, record_count, position):
    """Assemble raw logical lab files; no ownership metadata or ZIP1 bytes inferred."""
    nr = unpack_from('<I', rd, 86)[0] if len(rd)>=94 else 0
    if not nr or type(record_count) is not int or not 0 <= record_count <= len(il_body)//12:
        raise ValueError('invalid extent or record count')
    def wrap(kind, count, body):
        return bytes(rd[:84])+pack('<HII',kind,count,len(body))+body
    io,il = wrap(21,nr,io_body), wrap(20,record_count,il_body)
    verify_pair(rd,typ,io,il,position)
    return io,il
