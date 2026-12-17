import struct
import unittest

from asc_stt import inspect_pair


def frame(kind, rows, size, body):
    h = bytearray(94)
    h[:8] = b"SIEMENS\x00"
    struct.pack_into("<HII", h, 84, kind, rows, size)
    return bytes(h) + body


def fixture(states=257):
    stt = b"".join(struct.pack("<H", i) + bytes(112) for i in range(states))
    names = b"A\0" * states
    tags = bytes(i % 256 for i in range(states))
    return (frame(18, states, len(names), bytes(104) + tags + names),
            frame(13, states, len(stt) + 94, stt))


class AscSttTest(unittest.TestCase):
    def test_wrap_preserves_full_ordinal(self):
        result = inspect_pair(*fixture())
        self.assertEqual(result["stt_rows"], 257)
        self.assertEqual(result["tag_wraps"], 1)

    def test_wrong_run_order_is_rejected(self):
        asc, stt = fixture()
        asc = bytearray(asc)
        asc[198 + 256] = 17
        with self.assertRaisesRegex(ValueError, "wrapped group ordinal"):
            inspect_pair(bytes(asc), stt)

    def test_invalid_stt_first_word_is_rejected(self):
        asc, stt = fixture()
        stt = bytearray(stt)
        stt[94 + 114 * 256 + 1] = 0
        with self.assertRaisesRegex(ValueError, "STT first word"):
            inspect_pair(asc, bytes(stt))

    def test_invalid_name_framing_is_rejected(self):
        asc, stt = fixture(3)
        for broken in (asc[:-1], asc[:-2] + b"\0\0", asc[:-1] + b"B"):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                inspect_pair(broken, stt)

    def test_same_region_is_not_proved_by_structure(self):
        # This intentionally does not compare a token or opaque directory.
        asc, stt = fixture(3)
        variant = asc[:94] + b"X" * 104 + asc[198:]
        self.assertEqual(inspect_pair(variant, stt), inspect_pair(asc, stt))


if __name__ == "__main__":
    unittest.main()
