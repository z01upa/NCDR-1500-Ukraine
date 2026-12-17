"""Prove that parcel support for long S4 is not map-container support."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "factory"))
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.NCDR224_NATIVE_PARCEL_WRITER import encode_s0_runs
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import container
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify


def fixture(continuation_x):
    xy = [(100, 100), (continuation_x, 100)] + [(110+i, 100) for i in range(5)]
    s4 = struct.pack("<4B5H6x", 5, 0, 0, 0, *range(5))
    s4 += b"".join(struct.pack("<BB4H", 17, 0, i, 0, 0, 0) for i in range(5))
    s5 = b"".join(struct.pack("<HHBBHHI", 0, 0, 255, 255, 0, i+2, 1) for i in range(5))
    sections = [encode_s0_runs([xy]), b"", b"", b"", s4, s5] + [b""]*5
    counts = [7, 0, 0, 0, 7, 5] + [0]*5
    index = b"".join(struct.pack("<HH", 46+sum(map(len, sections[:i])), n)
                     for i, n in enumerate(counts))
    return index + bytes(2) + b"".join(sections)


class LongS4Boundary(unittest.TestCase):
    def check_boundary(self, continuation_x, error):
        raw = fixture(continuation_x)
        parcel = read(raw)
        self.assertEqual(sorted(parcel["nodes"]), [0, 2, 3, 4, 5, 6])
        self.assertEqual(parcel["nodes"][0]["refs"], list(range(5)))
        self.assertEqual([e["ends"] for e in parcel["edges"]],
                         [[(False, 0), (False, i+2)] for i in range(5)])
        blob, _ = container({"lab-0": ((100, 100, 114, 100), raw)})
        with self.assertRaisesRegex(ValueError, error):
            verify(blob)

    def test_continuation_repeats_head_coordinates(self):
        self.check_boundary(100, "^unsupported coordinates$")

    def test_distinct_continuation_isolates_short_side_gate(self):
        self.check_boundary(101, "^wrong local side$")


if __name__ == "__main__":
    unittest.main()
