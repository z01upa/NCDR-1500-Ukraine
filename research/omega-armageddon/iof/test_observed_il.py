import unittest
from hashlib import sha256
from test_audit import fixture
from header_pair import assemble_lab
from rebind import Row, Snapshot
from observed_il import verify_observed_il


def case():
    rd, typ, io, il, pos = fixture()
    il[102:105] = b'ABC'
    il[118:121] = b'DEF'
    io, il = assemble_lab(rd, typ, io[94:], il[94:], 2, pos)
    mp0 = b'pinned test MP0'
    reviewed = ((Row(0,1,4098), b'ABC'), (Row(0,2,4099), b'DEF'))
    pins = tuple(sha256(buf).hexdigest() for buf in (typ, io, il))
    snap = Snapshot(sha256(mp0).hexdigest(),sha256(rd).hexdigest(),(),(),
                    frozenset(row for row, _ in reviewed) | {Row(0,1,4100),Row(1,0,4098)})
    return snap, mp0, rd, typ, io, il, pins, lambda p,s: pos(p,2 if s==4 else s), reviewed


class ObservedIL(unittest.TestCase):
    def test_exact(self):
        args = case()
        self.assertEqual(verify_observed_il(*args), args[-1])

    def test_bad_plans(self):
        args = case()
        a,b = args[-1]
        for plan in ((), (a,), (a,b,a), (b,a), ((a[0], b'ABD'), b),
                     ((Row(0,1,4100), a[1]), b), ((Row(1,0,4098), a[1]),)):
            with self.subTest(plan=plan), self.assertRaises(ValueError):
                verify_observed_il(*args[:-1], plan)

    def test_bad_pins(self):
        for index, offset in ((1,0), (2,0), (3,161), (4,94), (5,102)):
            args = list(case())
            modified = bytearray(args[index])
            modified[offset] ^= 1
            args[index] = bytes(modified)
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, 'pin'):
                verify_observed_il(*args)


class ObservedMigration(unittest.TestCase):
    def test_transplant_cannot_bypass_old_pair(self):
        from dataclasses import replace
        from explicit_rebuild import rebuild, rebuild_from_observed
        from test_explicit_rebuild import fixture as migration
        from explicit import Entry, bodies
        old,new,old_bytes,new_bytes,typ,typ_digest,reviewed,new_position = migration()
        old_rd = new_bytes[1]
        old_bytes = (old_bytes[0],old_rd)
        old = replace(old, rd=sha256(old_rd).hexdigest())
        names = [(bytes([c]),b'') for c in b'BCA']
        groups = [[] for _ in names]
        for row, opaque in reviewed:
            groups[row.owner].append(Entry(row.target,row.head,opaque))
        old_position = lambda p,i: (10,20) if (p,i)==(1,1) else None
        io,il = bodies(groups,names,lambda owner,key:key==4097)
        io,il = assemble_lab(old_rd,typ,io,il,len(reviewed),old_position)
        old_pins = tuple(sha256(x).hexdigest() for x in (typ,io,il))
        args = old,new,old_bytes,new_bytes,(typ,io,il),old_pins,old_position,typ,typ_digest,new_position
        self.assertEqual(rebuild_from_observed(*args,reviewed),
                         rebuild(old,new,old_bytes,new_bytes,typ,typ_digest,reviewed,new_position))
        with self.assertRaisesRegex(ValueError,'coverage, order or bytes'):
            rebuild_from_observed(*args, [(reviewed[0][0],b'bad'),*reviewed[1:]])
