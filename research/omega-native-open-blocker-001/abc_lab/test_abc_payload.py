import contextlib
import hashlib
import io
from pathlib import Path
import struct
import tempfile
import unittest

from abc_payload import composer_charset_utf16le, inspect_abc, main, read_abc, write_lab_payload


class ABCLabTest(unittest.TestCase):
    def test_file_arithmetic_boundaries(self):
        self.assertEqual(read_abc(bytes(95)), b"")
        self.assertEqual(len(read_abc(bytes(349))), 254)
        for length in (0, 94, 350):
            with self.subTest(length=length), self.assertRaises(ValueError):
                read_abc(bytes(length))

    def test_known_slice_and_order(self):
        frame = bytes(range(94)) + b"Z\x80Aa!"
        self.assertEqual(read_abc(frame), b"Z\x80Aa")
        self.assertEqual(write_lab_payload([90, 128, 65, 97]), b"Z\x80Aa")

    def test_reader_does_not_claim_oem_content_constraints(self):
        report = inspect_abc(bytes(94) + b"A\0A!")
        self.assertEqual(report["nul_entries"], 1)
        self.assertEqual(report["distinct_entries"], 2)
        self.assertEqual(report["status"], "LAB_ONLY_NO_GO")

    def test_envelope_is_observed_but_not_enforced(self):
        prefix = bytearray(94)
        struct.pack_into("<HII", prefix, 84, 28, 3, 3)
        original = bytes(prefix) + b"A\xc0:"
        first = inspect_abc(original)["envelope_observations"]
        self.assertEqual(first["word_84_u16le"], 28)
        self.assertTrue(first["word_86_matches_body_bytes"])
        self.assertTrue(first["word_90_matches_body_bytes"])
        self.assertTrue(first["suffix_is_ascii_colon"])
        prefix[86] = 2
        variant = bytes(prefix) + b"A\xc0!"
        view = inspect_abc(variant)["envelope_observations"]
        self.assertEqual(view["bytes_after_prefix_including_suffix"], 3)
        self.assertFalse(view["word_86_matches_body_bytes"])
        self.assertTrue(view["word_90_matches_body_bytes"])
        self.assertFalse(view["suffix_is_ascii_colon"])
        self.assertEqual(read_abc(variant), read_abc(original))

    def test_composer_widens_high_bytes_and_excludes_trailer(self):
        prefix = bytes(94)
        self.assertEqual(composer_charset_utf16le(prefix + b"\xc0AZ`"),
                         b"\xc0\0A\0Z\0\0\0")
        self.assertEqual(composer_charset_utf16le(prefix + b"\xff" * 254 + b"!"),
                         b"\xff\0" * 254 + b"\0\0")

    def test_composer_stops_at_first_nul(self):
        prefix = bytes(94)
        for src, expected in ((b"A\0Z:", b"A\0\0\0"), (b"\0Z:", b"\0\0"),
                              (b"X", b"\0\0")):
            with self.subTest(src=src):
                self.assertEqual(composer_charset_utf16le(prefix + src), expected)

    def test_writer_profiles(self):
        for entries in (None, (), [], [0], [1, 1], [True], [256], [-1],
                        [1.0], list(range(1, 256))):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                write_lab_payload(entries)
        self.assertEqual(len(write_lab_payload(list(range(254, 0, -1)))), 254)

    def test_cli_fragment_only_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "order.json"
            source.write_text("[255,65,97]", encoding="utf-8")
            target = root / "order.payload"
            wrong = root / "NEW.ABC"
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["write-lab-payload", str(source), str(target)]), 0)
            self.assertIn(hashlib.sha256(b"\xffAa").hexdigest(), out.getvalue())
            self.assertEqual(target.read_bytes(), b"\xffAa")
            source.write_text("[1]", encoding="utf-8")
            for path in (target, wrong):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as rc:
                    main(["write-lab-payload", str(source), str(path)])
                self.assertEqual(rc.exception.code, 2)
            self.assertEqual(target.read_bytes(), b"\xffAa")
            self.assertFalse(wrong.exists())


if __name__ == "__main__":
    unittest.main()
