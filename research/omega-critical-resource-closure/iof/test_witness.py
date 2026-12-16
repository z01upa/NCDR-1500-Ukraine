from struct import pack
import unittest
from witness import probe

def make(key):
    header=bytes(94)
    slots=b''.join(pack('<IH',p,n) for p,n in [(94,4),(0,32770),(142,2),(0,32768)])
    il=b''.join(pack('<II4x',t,k) for t,k in [(1,5),(2,5),(1,5),(2,key),(3,7),(3,8)])
    return header+slots,header+il

class Probe(unittest.TestCase):
    def test_multiplicity(self):
        self.assertEqual(probe(*make(5)),(1,1,(2,1,2)))
        self.assertEqual(probe(*make(6)),(0,0,None))
    def test_bad_reference(self):
        slots,il=make(5)
        with self.assertRaises(ValueError):
            probe(slots,il[:94]+pack('<I',4)+il[98:])
    def test_trailing(self):
        slots,il=make(5)
        with self.assertRaises(ValueError):
            probe(slots,il+b'X')
