import io
import struct
import unittest

from zip1_extent import inspect_block_span


def blob(declared=9, mid=31, end=40):
    # 2 blocks: span 5, logical size 7, three offsets, 12 payload bytes.
    return struct.pack("<4sIIIIII", b"zip\x01", 5, 7, declared, 28, mid, end) + bytes(12)


class Zip1ExtentTest(unittest.TestCase):
    def test_derived_value_not_copied_from_header(self):
        for observed in (0, 8, 9, 10):
            result = inspect_block_span(io.BytesIO(blob(observed)))
            self.assertEqual(result["metadata_fragment"], {"offset": 12, "u32le_value": 9})
            self.assertEqual(result["matches_observed_profile"], observed == 9)

    def test_monotonic_repartition_changes_maximum(self):
        result = inspect_block_span(io.BytesIO(blob(mid=32)))
        self.assertFalse(result["matches_observed_profile"])
        self.assertEqual(result["metadata_fragment"]["u32le_value"], 8)

    def test_bad_extent_is_rejected(self):
        for data in (blob()[:15], blob()[:-1], blob() + b"X", blob(mid=28),
                     blob(end=41), blob(mid=41), blob()[:16] + b"\0" + blob()[17:]):
            with self.subTest(data=data), self.assertRaises(ValueError):
                inspect_block_span(io.BytesIO(data))


if __name__ == "__main__":
    unittest.main()
