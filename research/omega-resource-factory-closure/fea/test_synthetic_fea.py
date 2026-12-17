import struct
import unittest
from synthetic_fea import build, verify, read_plain
from fea_records import cell, records


class Synthetic(unittest.TestCase):
    def test_roundtrip(self):
        data = build()
        self.assertEqual(data, build())
        self.assertEqual(verify(data)['records'], 15)
        for lev in range(4):
            for index in range(4):
                plain,count,*_ = cell(data,lev,index)
                self.assertEqual(count, int(index!=1)+int(index==3 and lev>0))
                self.assertEqual([r.kind for _,_,r in records(plain,count)],
                                 ([] if index==1 else [20+lev])+([195] if count==2 else []))

    def test_directory(self):
        data = build()
        for level in range(4):
            base = 100+76*level
            start, = struct.unpack_from('>I',data,base+72)
            for off in [base+43,base+75,*range(start,start+50)]:
                bad = bytearray(data)
                bad[off] ^= 1
                with self.subTest(level=level,off=off),self.assertRaises(ValueError):
                    verify(bad)
        for bad in (data+b'x',data[:-1]):
            with self.assertRaises(ValueError):
                verify(bad)

    def test_inner(self):
        plain,count,*_ = cell(build(),3,3)
        features = tuple(r for _,_,r in records(plain,count))
        for i in range(len(plain)):
            bad = bytearray(plain)
            bad[i] ^= 1
            with self.subTest(i=i), self.assertRaises(ValueError):
                read_plain(bad,features)
        with self.assertRaises(ValueError):
            read_plain(plain+b'x',features)
