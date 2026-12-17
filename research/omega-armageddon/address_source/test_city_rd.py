from struct import pack
from unittest import TestCase
from city_rd import verify


class LogicalRD(TestCase):
    def test_independent_exact_geometry_name_header_and_opaque(self):
        prefix=b'SIEMENS\0'+bytes(76)
        rows=[(b'ALPHA',(-100,-30,120,60)),(b'BETA',(20,35,1,2))]
        raw=prefix+pack('<HII',4,2,214)+b''.join(bytes(8)+pack('<4i',*xy)+key.ljust(36,b'\0') for key,xy in rows)
        verify(raw,prefix,rows)
        for offset in (0,84,86,90,94,106,118,213):
            corrupt=bytearray(raw);corrupt[offset]^=1
            with self.subTest(offset=offset),self.assertRaises(ValueError):
                verify(corrupt,prefix,rows)
        with self.assertRaises(ValueError):
            verify(raw,prefix,rows[::-1])
