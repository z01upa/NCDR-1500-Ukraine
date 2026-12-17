"""Synthetic coverage for a read-only parser; no stock resource needed."""
import struct
import unittest
import zlib
from pdx_inspect import inflate, inspect, row

def make():
    same = b'TEST POINT\0TEST STREET\0' + struct.pack('>2I',1,30) + b'TEST CITY\0\0'+struct.pack('>iiIII',21,37,0,4,1)
    cat = b'TEST CLASS\0'+struct.pack('>10IB',4444,1,1,0,10,10,11,11,1,0,1)
    i1 = 158+len(cat)
    d1 = i1+12
    i2 = d1+len(same)
    d2 = i2+12
    head=bytearray(94)
    head[:7]=b'SIEMENS'
    head[48:52]=b'TEST'
    struct.pack_into('<H',head,84,26)
    return (bytes(head)+struct.pack('>6i10I',0,0,100,100,100,100,1,158,1,i1,1,d1,1,i2,0,d2)+cat
            +struct.pack('>3I',30,1,0)+same+struct.pack('>3I',25,1,0)+same)

def wrap(logical):
    pages=[zlib.compress(logical[p:p+3072]) for p in range(0,len(logical),3072)]
    pts=[16+4*(len(pages)+1)]
    for z in pages:
        pts.append(pts[-1]+len(z))
    return b'zip\x01'+struct.pack('<3I',3072,len(logical),123)+struct.pack('<'+'I'*len(pts),*pts)+b''.join(pages)

class Pdx(unittest.TestCase):
    def test_independent_lookups(self):
        a=inspect(make())
        self.assertEqual((a['primary']['rows'],a['secondary']['rows']),(1,1))
        self.assertEqual((a['primary']['key_mismatches'],a['secondary']['key_mismatches']),(0,0))
        self.assertEqual(a['secondary']['matched_primary_rows'],1)
    def test_secondary_wrong_key_reported(self):
        a=bytearray(make())
        idx=struct.unpack_from('>I',a,146)[0]
        struct.pack_into('>I',a,idx,24)
        self.assertEqual(inspect(bytes(a))['secondary']['key_mismatches'],1)
    def test_bad_endian_rejected(self):
        a=bytearray(make())
        struct.pack_into('<I',a,118,1)
        with self.assertRaises(ValueError):inspect(bytes(a))
    def test_truncated_tail_rejected(self):
        with self.assertRaises(ValueError):inspect(make()[:-1])
    def test_overlong_tail_rejected(self):
        with self.assertRaises(ValueError):inspect(make()+b'X')
    def test_zip1_multi_page(self):
        a=make()+bytes(10000)
        z=wrap(a)
        self.assertEqual(inflate(z),(a,{'pages':4,'word12_unknown':123}))
    def test_bad_pointer_rejected(self):
        a=bytearray(wrap(make()))
        struct.pack_into('<I',a,16,22)
        with self.assertRaises(ValueError):inflate(bytes(a))
    def test_bad_zlib_rejected(self):
        a=bytearray(wrap(make()))
        a[-1]^=1
        with self.assertRaises(ValueError):inflate(bytes(a))
if __name__=='__main__':unittest.main()
