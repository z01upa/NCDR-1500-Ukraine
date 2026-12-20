"""Unit controls for the bounded S8 native parcel compiler (no original data)."""
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory
import unittest

import s8_layout_012 as s8


ROOT = Path(__file__).resolve().parents[4]
OFF = s8.SLOT_OFF
HEADER = s8.ROW.pack(19, 0, 3)


def parcel(**sections):
    """Separate fixture assembler: explicit eleven section extents."""
    encoded = bytearray(46)
    for sect in range(11):
        raw, count = sections.get(str(sect), (b"", 0))
        pack_into("<HH", encoded, 4 * sect, len(encoded), count)
        encoded.extend(raw)
    pack_into("<H", encoded, 44, len(sections.get("10", (b"", 0))[0]))
    return bytes(encoded)


class NumericTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.numeric = s8.helper(ROOT, "numeric")

    def test_split_retains_order_and_explicitly_unused_slots(self):
        slots = ((1, 33, 11), (0, 32, 10))
        pair = s8.authored_rows(HEADER, slots, self.numeric, split=True)
        joined = s8.authored_rows(HEADER, slots, self.numeric, split=False)
        self.assertEqual(len(b"".join(pair)), 22)
        self.assertEqual([w[:7] for w in (*pair, *joined)], [HEADER] * 3)
        self.assertEqual([s8.semantic(x) for x in pair], [(slots[0], OFF), (OFF, slots[1])])
        self.assertEqual(s8.semantic(joined[0]), slots)

    def test_different_signed_delta_cannot_be_written_into_one_row(self):
        slots = ((1, 33, 11), (0, 32, 98))
        self.assertEqual(len(s8.authored_rows(HEADER, slots, self.numeric, split=True)), 2)
        with self.assertRaisesRegex(ValueError, "share a signed delta"):
            s8.authored_rows(HEADER, slots, self.numeric, split=False)

    def test_anchor_and_delta_at_documented_numeric_limits(self):
        for a, b in [(262143, 262654), (65537, 65025)]:
            slots = ((2, a, b), OFF)
            row, = s8.authored_rows(HEADER, slots, self.numeric, split=False)
            self.assertEqual(s8.semantic(row), slots)
        for a, b in [(262144, 262151), (512, 1024), (2048, 1535)]:
            with self.assertRaisesRegex(ValueError, "required section"):
                s8.authored_rows(HEADER, ((2, a, b), OFF), self.numeric, split=True)

    def test_wrong_parity_and_an_all_off_request_refused(self):
        with self.assertRaisesRegex(ValueError, "parity"):
            s8.authored_rows(HEADER, ((0, 34, 37), OFF), self.numeric, split=True)
        with self.assertRaisesRegex(ValueError, "no operative slot"):
            s8.authored_rows(HEADER, (OFF, OFF), self.numeric, split=False)

    def test_unknown_tag_and_non_local_ordinal_refused(self):
        slots = ((2, 100, 105), OFF)
        for association in (s8.ROW.pack(9, 0x40, 4), s8.ROW.pack(4096, 0, 4)):
            with self.assertRaisesRegex(ValueError, "association flags"):
                s8.authored_rows(association, slots, self.numeric, split=True)


class FrameTests(unittest.TestCase):
    def test_splice_relocates_s9_and_s10_without_altering_their_bytes(self):
        s8_old = b"\xAE" * 11
        s8_new = b"\x81" * 22
        raw = parcel(**{"8": (s8_old, 1), "9": (b"\xAA"*13, 1), "10": (b"\xDE\xAD\xC0\xDE", 1)})
        visible = s8.Parcel.read(raw)
        tagged = s8.reframe(raw, s8_new)
        ref = s8.Parcel.read(tagged)
        self.assertEqual(ref.idx[8], (46, 2))
        self.assertEqual(ref.sections[8], s8_new)
        for i in (9, 10):
            self.assertEqual(ref.idx[i], (visible.idx[i][0] + 11, visible.idx[i][1]))
            self.assertEqual(ref.sections[i], visible.sections[i])
        self.assertEqual(s8.reframe(tagged, s8_old), raw)

    def test_refuses_partial_row_and_a_lying_section_count(self):
        raw = parcel()
        with self.assertRaisesRegex(ValueError, "row width"):
            s8.reframe(raw, b"\0"*10)
        wrong = parcel(**{"9": (b"\0"*13, 2)})
        with self.assertRaisesRegex(ValueError, "count mismatch"):
            s8.reframe(wrong, b"")

    def test_unsigned16_raw_parcel_limit_cannot_wrap(self):
        raw = parcel(**{"0": (b"\0"*(65535-46), 0)})
        self.assertEqual(len(s8.reframe(raw, b"")), 65535)
        with self.assertRaisesRegex(ValueError, "raw parcel field"):
            s8.reframe(raw, b"\0"*11)

    def test_reports_local_endpoints_without_promoting_nonlocal_arm(self):
        first = s8.S5.pack(0x8000, 2, 3, 0x1f)
        second = s8.S5.pack(0x1000, 2, 3, 0x1f)
        third = s8.S5.pack(0, 3, 3, 99)
        r = s8.Parcel.read(parcel(**{"5": (first+second+third, 3)}))
        self.assertEqual(r.local(0), (2, 3, 31))
        self.assertIsNone(r.local(1))
        self.assertIsNone(r.local(2))

    def test_public_or_reused_artifact_paths_are_inadmissible(self):
        with TemporaryDirectory() as t:
            other = Path(t) / "ordinary.bin"
            with self.assertRaisesRegex(ValueError, "fresh private"):
                s8.install_private(other, {}, b"")
            good = Path(t) / ("restricted" + s8.SUFFIX)
            s8.install_private(good, {}, b"test")
            with self.assertRaisesRegex(ValueError, "fresh private"):
                s8.install_private(good, {}, b"rewrite")
            self.assertEqual((good / "RECEIPT.json").read_bytes(), b"test")


if __name__ == "__main__":
    unittest.main()
