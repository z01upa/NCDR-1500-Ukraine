import struct
import unittest
from category import CAT, FIELDS, catalogue

def fixture(codes, trailing=b''):
    body=b''.join(b'LAB\0'+CAT.pack(code,2,1,0,3,3,4,4,1,0,2) for code in codes)+trailing
    header=bytearray(158)
    header[:7]=b'SIEMENS'
    struct.pack_into('<H',header,84,26)
    FIELDS.pack_into(header,94,0,0,0,0,0,0,len(codes),158,1,158+len(body),0,0,0,0,0,0)
    return bytes(header)+body

class CategoryTest(unittest.TestCase):
    def test_normal(self):
        self.assertEqual(catalogue(fixture([8231,1234]))[8231],(b'LAB',2,1,1,2))

    def test_duplicate_rejected(self):
        with self.assertRaisesRegex(ValueError,'duplicate'):
            catalogue(fixture([8231,8231]))

    def test_truncated_rejected(self):
        with self.assertRaisesRegex(ValueError,'extent'):
            catalogue(fixture([8231])[:-1])

    def test_trailing_rejected(self):
        with self.assertRaisesRegex(ValueError,'trailing'):
            catalogue(fixture([8231],b'x'))
