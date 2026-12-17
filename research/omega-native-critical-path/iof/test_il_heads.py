import unittest, struct
from il_heads import links, valid, heads
class Guards(unittest.TestCase):
    def setUp(self):
        self.iof=bytes(94)+struct.pack('<IHIHIH',94,2,0,32769,0,32770)
        self.il=bytes(94)+b''.join(struct.pack('<II3x',k,k)+b'X\0' for k in (1,2))
    def test_index(self):
        self.assertEqual(list(links(self.iof,self.il)),[1,2])
    def test_negative(self):
        for i,b in ((self.iof,self.il[:-1]),(self.iof,self.il+b'x'),(self.iof, self.il[:107]+self.il[94:107]),(self.iof[:94]+b'q'+self.iof[95:],self.il)):
            with self.assertRaises(ValueError):list(links(i,b))
    def test_heads(self):
        d=bytearray(76);struct.pack_into('<HHH',d,16,46,3,76);d[46]=5;d[66]=2
        h=[heads(d)]
        self.assertEqual([valid(k,h) for k in (0,1,2,3,4096)], [True,False,True,False,False])
