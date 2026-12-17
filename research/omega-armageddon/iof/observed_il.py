"""Verify old opaque/list provenance before transplant, never infer an implicit list."""
from hashlib import sha256
if __package__:
    from .audit import audit
    from .header_pair import header_checks
    from .rebind import Row
else:
    from audit import audit
    from header_pair import header_checks
    from rebind import Row


def verify_observed_il(old, mp0, rd, typ, io, il, pins, position, reviewed):
    if len(pins) != 3 or (old.mp0, old.rd, *pins) != tuple(
        sha256(resource).hexdigest() for resource in (mp0, rd, typ, io, il)
    ):
        raise ValueError('old resource pin mismatch')
    expected = {}
    reviewed = tuple(reviewed)
    for row, opaque in reviewed:
        if type(row) is not Row or any(type(x) is not int for x in (row.owner, row.target, row.head)):
            raise ValueError('explicit row required')
        if row not in old.references or type(opaque) is not bytes or len(opaque) != 3:
            raise ValueError('unverified directed row or bytes')
        expected.setdefault(row.owner, []).append((row, opaque))
    if not expected:
        raise ValueError('no reviewed explicit owners')
    actual = {owner: [] for owner in expected}

    def observe(owner, target, key, opaque):
        if owner in actual:
            actual[owner].append((Row(owner, target, key), opaque))

    n, declared = header_checks(rd, io, il)
    owners, _, rows = audit(rd, typ, io, il, position, observe_bytes=observe)
    if (owners, rows) != (n, declared):
        raise ValueError('decoded IL record count')
    if expected != actual:
        raise ValueError('old explicit list differs in coverage, order or bytes')
    return reviewed
