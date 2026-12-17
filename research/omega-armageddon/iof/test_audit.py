from struct import pack_into, pack
import unittest
from audit import audit


def fixture():
    rd,typ=bytearray(274),bytearray(202)
    pack_into('<I',rd,86,3)
    pack_into('<I',typ,86,2)
    pack_into('<4i',rd,102,20,20,-10,-10)
    pack_into('<H',rd,159,1)
    rd[178:179]=b'A'
    rd[238:239]=b'B'
    typ[161:163]=b'ST'
    io=bytearray(94)+pack('<IHIHIH',94,2,0,32770,0,32768)
    il=bytearray(94)+pack('<II3x',1,4098)+b'A ST\0'+pack('<II3x',2,4099)+b'B\0'
    return rd,typ,io,il,lambda b,i: {(1,2):(10,10),(1,3):(20,20)}.get((b,i))


class Joined(unittest.TestCase):
    def test_directional(self):
        self.assertEqual(audit(*fixture()),(3,1,2))

    def test_changes(self):
        for index,at in [(0,102),(0,159),(1,161),(2,94),(2,98),(2,105),
                         (3,94),(3,99),(3,105),(3,109),(3,110)]:
            args=fixture()
            args[index][at]^=128 if index==2 and at==105 else 1
            with self.subTest(index=index,at=at),self.assertRaises(ValueError):
                audit(*args)

    def test_missing(self):
        for k in range(4):
            args=fixture()
            args[k].pop()
            with self.assertRaises(ValueError):
                audit(*args)
