"""Synthetic controls only; no stock responses or OEM fixtures."""

import contextlib
import io
from pathlib import Path
import tempfile
import unittest

from zone_modes import SELECTORS, encode_mode_fragment, inspect_mode_window, main


class ModeFragmentTests(unittest.TestCase):
    def test_ten_offsets_and_independent_flips(self):
        modes = {key: 1 for key in SELECTORS}
        frozen = dict(ABC=29, CTY=4, CT=21, CL=20, RD=1, RT=23,
                      RL=22, IL=24, IOF=25, PDX=27)
        for key, offset in frozen.items():
            with self.subTest(key=key):
                selected = modes | {key: 4}
                artifact = encode_mode_fragment(selected)
                self.assertEqual(len(artifact["digits"]), 10)
                self.assertEqual(artifact["digits"][str(offset)], "4")
                sample = bytearray(b"a!" + b"." * 23 + b" " + b"." * 29)
                for title, position in frozen.items():
                    sample[25 + position] = ord(str(selected[title]))
                self.assertEqual(inspect_mode_window(bytes(sample))["observed_modes"],
                                 selected)

    def test_exact_bound_and_cap(self):
        full = b"a!" + b"." * 45 + b" " + b"1" * 29
        self.assertEqual(len(full), 77)
        self.assertEqual(inspect_mode_window(full)["anchor"], 47)
        for raw in (b"", b"a!" + b"." * 75, full[:-1],
                    b"a!!" + full[2:]):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                inspect_mode_window(raw)

    def test_cli_rejects_duplicate_json_selectors(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "modes.json"
            src.write_text('{"ABC": 1, "ABC": 4}', encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as raised:
                    main(["fragment", str(src)])
            self.assertEqual(raised.exception.code, 2)
            self.assertIn("duplicate JSON selector", err.getvalue())

    def test_unsupported_modes_are_observations_not_writable(self):
        m = {key: 1 for key in SELECTORS}
        for bad in (True, 0, 2, None, "4"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                encode_mode_fragment(m | {"ABC": bad})
        for bad in ({}, m | {"UNKNOWN": 1}):
            with self.assertRaises(ValueError):
                encode_mode_fragment(bad)
        self.assertEqual(inspect_mode_window(
            b"a!" + b"." * 23 + b" " + b"2" * 29
        )["observed_modes"]["ABC"], 2)


if __name__ == "__main__":
    unittest.main()
