import struct as s
import unittest
from labels import compare,validate_profile
class TestProfile(unittest.TestCase):
    def test_preserve_target_not_owner_or_partial_token(self):
        rd=bytearray(274)
        s.pack_into('<I',rd,86,3)
        for k,name in enumerate((b'NORTH',b'PARK',b'OTHER')):
            off=118+60*k
            rd[off:off+len(name)]=name
        iof=bytes(94)+s.pack('<IHIHIH',94,2,0,32768,0,32768)
        for name,valid in [(b'PARK',True),(b'PARK ROAD',True),(b'PARKWAY',False),(b'NORTH ROAD',False)]:
            il=bytes(94)+s.pack('<II3x',1,8)+name+b'\0'+s.pack('<II3x',2,9)+b'OTHER\0'
            score=compare(rd,iof,il)
            if valid:validate_profile(score)
            else:
                with self.assertRaises(ValueError):validate_profile(score)
