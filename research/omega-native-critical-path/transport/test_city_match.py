import unittest,struct
from city_match import label,check_headers

class Check(unittest.TestCase):
    def setUp(self):
        self.b=bytearray(158); self.c=bytearray(94+178)
        for x in (self.b,self.c): x[:7]=b'SIEMENS'
        struct.pack_into('<H',self.b,84,26)
        struct.pack_into('<HII',self.c,84,3,1,len(self.c))
        self.c[128:132]=b'CITY'
    def test_first(self):
        self.assertEqual(label(self.c,0,check_headers(self.b,self.c)),b'CITY')
    def test_outside(self):
        for k in (-1,1):
            with self.assertRaises(ValueError): label(self.c,k,1)
    def test_identity(self):
        self.c[48]=42
        with self.assertRaises(ValueError): check_headers(self.b,self.c)
    def test_short(self):
        with self.assertRaises(ValueError): check_headers(self.b,self.c[:-1])
