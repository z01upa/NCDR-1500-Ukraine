import struct
import unittest
from order import audit
def case(rows):
    hdr=bytes(94)
    return (hdr+struct.pack('<IHIHIH',94,len(rows),0,32768,0,32768),
            hdr+b''.join(struct.pack('<II',r,k)+bytes(3)+t+b'\0' for r,k,t in rows))
class OrderTest(unittest.TestCase):
    def test_different_comparators(self):
        d=audit(*case([(2,10,b'Alfa'),(1,11,b'Beta')]))
        self.assertEqual((d['rd_down'],d['key_up'],d['text_unsigned_bytes_up']),(1,1,1))
    def test_tamper_duplicate(self):
        with self.assertRaises(ValueError):
            audit(*case([(2,10,b'Alfa'),(2,11,b'Beta')]))
    def test_nothing_in_implicit_lists_is_inferred(self):
        h=bytes(94)
        self.assertEqual(audit(h+struct.pack('<IH',0,32900),h),{})
