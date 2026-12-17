"""No proprietary bytes required for these incidence tests."""
import struct,unittest
from stock8 import verify
def fixture():
    s4=struct.pack('<BBH8H',8,0,0,*range(8))+b''.join(
        struct.pack('<BBH6x',17,0,j) for j in range(8))
    s5=b''.join(struct.pack('<HHBBHHI',0,0,255,255,0,j+2,10) for j in range(8))
    counts=[10,0,0,0,10,8,0,0,0,0,0]
    parts=[b'',b'',b'',b'',s4,s5]+[b'']*5
    payload=bytearray(); directory=bytearray()
    for part,count in zip(parts,counts,strict=True):
        directory.extend(struct.pack('<HH',46+len(payload),count));payload+=part
    return directory+bytes(2)+payload
class Tests(unittest.TestCase):
    def test_degree_eight_heads(self):
        self.assertEqual(verify(fixture()),dict(degree8_slots=[0],declared_slots=10,decoded_heads=9,checked_edges=8))
    def test_ninth_rejected(self):
        b=fixture();b[46]=9
        with self.assertRaisesRegex(ValueError,'degree'):verify(b)
    def test_continuation_endpoint_rejected(self):
        b=fixture();struct.pack_into('<H',b,46+100+6,1)
        with self.assertRaisesRegex(ValueError,'not a head'):verify(b)
    def test_bad_eighth_ref(self):
        b=fixture();struct.pack_into('<H',b,46+18,9)
        with self.assertRaisesRegex(ValueError,'incidence'):verify(b)
    def test_not_repeated_record(self):
        b=fixture();struct.pack_into('<H',b,46+18,0)
        with self.assertRaisesRegex(ValueError,'incidence'):verify(b)
if __name__=='__main__':unittest.main()
