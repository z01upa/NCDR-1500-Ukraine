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

    def test_city_names_use_preceding_decoded_prefix(self):
        _, stt = fixture(2)
        labels = [b"ABCD", b"ABEF", b"ABEG"]
        ascii_rows = b"ABCD\0\x02EF\0\x03G\0"
        # The compressed second row crosses an STT boundary.
        asc = frame(18, 3, len(ascii_rows), bytes(104) + b"\0\1\1" + ascii_rows)
        city = b"".join(bytes(34) + label.ljust(144, b"\0") for label in labels)
        cty = frame(3, 3, len(city) + 94, city)
        self.assertEqual(inspect_pair(asc, stt, cty)["asc_prefix_encoded_rows"], 2)
        bad = asc.replace(b"\x03G", b"\x07G")
        with self.assertRaisesRegex(ValueError, "prefix exceeds"):
            inspect_pair(bad, stt, cty)
        swapped = frame(3, 3, len(city) + 94, city[178:356] + city[:178] + city[356:])
        with self.assertRaisesRegex(ValueError, "differs from CTY ordinal"):
            inspect_pair(asc, stt, swapped)

    def test_same_region_is_not_proved_by_structure(self):
        # This intentionally does not compare a token or opaque directory.
        asc, stt = fixture(3)
        variant = asc[:94] + b"X" * 104 + asc[198:]
        self.assertEqual(inspect_pair(variant, stt), inspect_pair(asc, stt))


if __name__ == "__main__":
    unittest.main()
