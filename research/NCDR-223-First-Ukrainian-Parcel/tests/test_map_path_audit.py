import struct
import unittest

from tools.audit_map_routes import local_incidence


def single_road():
    header = bytearray(46)
    starts = (46, 46, 46, 46, 46, 66, 80, 80, 80, 80, 80)
    counts = (2, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0)
    for i, row in enumerate(zip(starts, counts)):
        struct.pack_into("<HH", header, 4 * i, *row)
    node = bytes([1, 0]) + bytes(8)
    edge = struct.pack("<5HI", 0, 0, 0, 0, 1, 100)
    return header + node * 2 + edge


class LocalIncidenceTests(unittest.TestCase):
    def test_count_valid_simple_road(self):
        self.assertEqual(local_incidence(single_road()), (2, 1, 0))

    def test_dangling_edge_endpoint(self):
        raw = single_road()
        struct.pack_into("<H", raw, 66 + 8, 2)
        with self.assertRaisesRegex(ValueError, "primary index"):
            local_incidence(raw)

    def test_damaged_back_reference(self):
        raw = single_road()
        raw[48] = 1
        with self.assertRaisesRegex(ValueError, "incidence mismatch"):
            local_incidence(raw)
