from dataclasses import replace
from hashlib import sha256
from struct import pack_into, unpack_from
import unittest

from explicit_rebuild import rebuild
from rebind import Snapshot, Row


def fixture():
    rd, typ = bytearray(274), bytearray(148)
    pack_into('<I',rd,86,3)
    pack_into('<I',typ,86,1)
    for i,name in enumerate(b'BCA'):
        pack_into('<4i',rd,102+60*i,20,20,-10,-10)
        rd[118+60*i] = name
    old_bytes, new_bytes = (b'old', b'old rd'), (b'new', bytes(rd))
    def snap(pair, roads, head):
        rows = frozenset(Row(a,b,head) for a in range(3) for b in range(3) if a!=b)
        return Snapshot(*(sha256(v).hexdigest() for v in pair),
                        tuple(zip('ABC',roads)), (('same source node',head),),rows)
    old,new = snap(old_bytes,(0,1,2),4097), snap(new_bytes,(2,0,1),8196)
    reviewed = [(r, b'abc') for r in sorted(old.references,key=lambda r:(r.owner,r.target))]
    return old,new,old_bytes,new_bytes,typ,sha256(typ).hexdigest(),reviewed,lambda p,i: (10,20) if (p,i)==(2,4) else None


class Roundtrip(unittest.TestCase):
    def test_changed_ordinals_and_head_keys(self):
        args = fixture()
        io,il = rebuild(*args)
        self.assertEqual(len(io),18)
        self.assertEqual(unpack_from('<II',il), (2,8196))
        self.assertEqual(il[8:13],b'abcA\0')
        self.assertEqual(rebuild(*args),(io,il))
    def test_incomplete_implicit_and_stale(self):
        a=list(fixture())
        for replacements in ({6:a[6][1:]},{6:[(32768,b'abc')]},{3:a[2]},
                             {5:'0'*64},{7:lambda *p:(9,20)}):
            args=a.copy()
            for i,value in replacements.items():
                args[i]=value
            with self.subTest(arg=list(replacements)),self.assertRaises(ValueError):
                rebuild(*args)
    def test_unverified_new_relation(self):
        a=list(fixture())
        a[1]=replace(a[1], references=a[1].references-{Row(0,2,8196)})
        with self.assertRaisesRegex(ValueError,'unverified new directed'):
            rebuild(*a)
