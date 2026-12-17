import struct as s
import unittest
from labels import compare

class LabelTests(unittest.TestCase):
    def test_direction_and_malformed_string(self):
        rd=bytearray(274)
        s.pack_into('<I',rd,86,3)
        for i,name in enumerate((b'OWNER',b'TARGET',b'OTHER')):
            off=118+60*i
            rd[off:off+len(name)]=name
        iof=bytes(94)+s.pack('<IHIHIH',94,2,0,32768,0,32768)
        il=bytes(94)+s.pack('<II3x',1,8)+b'TARGET\0'+s.pack('<II3x',2,9)+b'ALTERNATE\0'
        out=compare(rd,iof,il)
        self.assertEqual((out['counts']['only_target'],out['counts']['mismatch_target']),(1,1))
        self.assertEqual(out['top_tail_triplets'],[[[0,0,0],2]])
        with self.assertRaises(ValueError):compare(rd,iof,il[:-1])
        changed=bytearray(il);changed[102]=1
        self.assertEqual(compare(rd,iof,changed)['tail_triplet_distinct'],2)
