from dataclasses import replace
from hashlib import sha256
from struct import unpack_from
from unittest import TestCase
from explicit import Entry, Implicit, bodies
from header_pair import assemble_lab, verify_pair
from logical_writer import write_logical_pair
from test_explicit_rebuild import fixture


def prepared(implicit=False):
    old,new,old_bytes,new_bytes,typ,typ_digest,reviewed,new_position = fixture()
    old_rd = new_bytes[1]
    old_bytes = (old_bytes[0],old_rd)
    old = replace(old, rd=sha256(old_rd).hexdigest())
    names = [(bytes([c]),b'') for c in b'BCA']
    groups = [[] for _ in names]
    for row, opaque in reviewed:
        groups[row.owner].append(Entry(row.target,row.head,opaque))
    if implicit:
        groups[0] = Implicit(0x8002)
    old_position = lambda p,i: (10,20) if (p,i)==(1,1) else None
    io,il = bodies(groups,names,lambda owner,key:key==4097)
    io,il = assemble_lab(old_rd,typ,io,il,len(reviewed)-2*implicit,old_position)
    pins = tuple(sha256(x).hexdigest() for x in (typ,io,il))
    return old,new,old_bytes,new_bytes,(typ,io,il),pins,old_position,typ,typ_digest,new_position,reviewed


class LogicalWriter(TestCase):
    def test_reindexed_reproducible_pair_and_readback(self):
        args = prepared()
        io,il = write_logical_pair(*args)
        self.assertEqual((io,il),write_logical_pair(*args))
        self.assertEqual(verify_pair(args[3][1],args[7],io,il,args[9]),(3,3,6))
        self.assertEqual(unpack_from('<II',il,94),(2,8196))

    def test_implicit_not_promoted(self):
        with self.assertRaises(ValueError):
            write_logical_pair(*prepared(True))

    def test_rehash_does_not_bind_other_typ(self):
        args = list(prepared())
        args[7] = bytes([1])+args[7][1:]
        args[8] = sha256(args[7]).hexdigest()
        with self.assertRaisesRegex(ValueError,'edition'):
            write_logical_pair(*args)

    def test_partial_and_stale_old_il(self):
        args = list(prepared())
        with self.assertRaises(ValueError):
            write_logical_pair(*args[:-1],args[-1][1:])
        args[5] = (*args[5][:2], 'f'*64)
        with self.assertRaisesRegex(ValueError,'pin'):
            write_logical_pair(*args)
