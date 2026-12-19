"""In-memory controls only; the genuine read-only CLI replay is separate."""
import io
import struct
import unittest
from pathlib import Path

import media_intervals_008 as m


def pt(order, label, lba, parent):
    return bytes((len(label), 0)) + struct.pack(order+"IH", lba, parent) + label + b"\0"*(len(label)%2)


class IntervalControls(unittest.TestCase):
    def test_exact_partition_and_gaps(self):
        sizes, gaps = m.account(9, [(5, 7, "payload"), (0, 2, "descriptor"), (3, 5, "directory")])
        self.assertEqual(sizes, {"payload": 2, "descriptor": 2, "directory": 2, "unassigned": 3})
        self.assertEqual(gaps, [(2, 3), (7, 9)])

    def test_shared_payload_counting_does_not_hide_ambiguity(self):
        for intervals in (
            [(0, 2, "meta"), (1, 4, "payload")],
            [(0, 2, "payload"), (0, 2, "payload")],
            [(1, 4, "payload"), (2, 3, "payload")],
            [(9, 10, "payload")],
            [(3, 3, "dir")],
        ):
            with self.subTest(intervals=intervals), self.assertRaises(ValueError):
                m.account(9, intervals)

    def test_path_table_real_little_big_contract(self):
        target = [("", 28, 1), ("/DB", 32, 1), ("/DB/SUB", 36, 2)]
        for p in (("<", "little"), (">", "big")):
            data = pt(p[0], b"\0", 28, 1) + pt(p[0], b"DB", 32, 1) + pt(p[0], b"SUB", 36, 2)
            self.assertEqual(m.path_table(data, p[1], "ascii", 64), target)
        data = pt(">", b"\0", 28, 1) + pt(">", "DB".encode("utf-16-be"), 32, 1)
        self.assertEqual(m.path_table(data, "big", "utf-16-be", 64), target[:2])

    def test_malformed_path_table_records(self):
        r = pt("<", b"\0", 28, 1)
        for bad in (b"", r[:-1], r[:-1] + b"x", r + pt("<", b"DB", 64, 1),
                    r + pt("<", b"DB", 35, 2), r + pt("<", b"../", 32, 1),
                    r + pt("<", b"DB", 35, 1) * 2):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                m.path_table(bad, "little", "ascii", 64)

    def test_wrong_endian_mirror_rejected(self):
        with self.assertRaisesRegex(ValueError, "endian mirrors"):
            m.both(b"\0\1\0\0\0\0\0\1", 0)

    def test_truncated_read_rejected(self):
        with self.assertRaisesRegex(ValueError, "short image"):
            m.read_at(io.BytesIO(b"a" * m.SECTOR), 1, 1)

    def test_wrong_unpinned_bytes_rejected(self):
        with self.assertRaisesRegex(ValueError, "only exact original CD_7184"):
            m.scan(Path(__file__).resolve())


if __name__ == "__main__":
    unittest.main()
