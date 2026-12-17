import unittest
from tools.kosice_s8_name_link import s8_projection


class FirstStreetProjectionTests(unittest.TestCase):
    def test_dword_offset_and_padding(self):
        row=bytes.fromhex("3a010043c6010003000400")
        expected=bytes.fromhex("3a0100a543c6010003000400")
        self.assertEqual(s8_projection(row),expected)

    def test_rejects_partial_row(self):
        with self.assertRaises(ValueError):
            s8_projection(bytes(10))
