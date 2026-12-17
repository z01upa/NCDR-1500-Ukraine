import unittest
from struct import pack, pack_into
from contract import read


def fixture(body):
    data=bytearray(46)+bytes(28)+body
    for i in range(11):
        pos = 46 if i<=5 else 74 if i<=8 else len(data)
        pack_into('<HH',data,i*4,pos,{5:2,8:len(body)//11}.get(i,0))
    return data


class Contract(unittest.TestCase):
    def test_order_and_opaque_words(self):
        body=b''.join(pack('<HBII',e,0,r,w) for e,r,w in
                      [(1,1,0xffffffff),(0,2,0x10000),(1,1,0xabcd4150)])
        self.assertEqual(body,b''.join(pack('<HBII',e,0,r,w) for e,r,w in read(fixture(body),3,3)))
        self.assertEqual(read(fixture(b''),3,3),())
    def test_rejects(self):
        data=fixture(pack('<HBII',1,0,2,0x10000))
        for pos in (0,22,32,34,36,44,74,76,77,83):
            bad=data.copy()
            bad[pos]^=4
            if pos==83: bad[pos]=0
            with self.subTest(pos=pos),self.assertRaises(ValueError):read(bad,3,3)
        for a,b in [(3,2),(2,3),(True,3),(0,3)]:
            with self.assertRaises(ValueError):read(data,a,b)
        with self.assertRaises(ValueError):read(data[:-1],3,3)
