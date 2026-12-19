"""Host reference tests; run pinned-input tests with MF006_ROM_TEST_INPUTS."""
from copy import deepcopy
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import rom_reference as rom


class Extents(unittest.TestCase):
    def setUp(self):
        self.data = bytes(range(16))
        self.coverage = {"base": 1024, "end": 1040,
                         "regions": [{"start": 1024, "end": 1029, "present": True},
                                     {"start": 1029, "end": 1031, "present": False},
                                     {"start": 1031, "end": 1040, "present": True}]}

    def test_exact_extent(self):
        self.assertEqual(rom.mapped_slice(self.data, self.coverage, 1031, 9), self.data[7:])

    def test_reject_hole_straddle_and_outside(self):
        for pos, length in ((1028, 2), (1029, 2), (1023, 1), (1039, 2), (1031, -1)):
            with self.subTest(pos=pos, length=length), self.assertRaises(ValueError):
                rom.mapped_slice(self.data, self.coverage, pos, length)

    def test_reject_nonboolean_and_ambiguous_regions(self):
        for flag in (1, "true", True):
            coverage = deepcopy(self.coverage)
            if flag is True:
                coverage["regions"].append(coverage["regions"][2])
            else:
                coverage["regions"][2]["present"] = flag
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                rom.mapped_slice(self.data, coverage, 1031, 4)

    def test_separate_private_folder_no_overwrite(self):
        with TemporaryDirectory() as d:
            output = Path(d) / "new"
            plan = {"stage": "synthetic_fixture"}
            rom.output_reference(output, b"synthetic fixture", plan)
            self.assertEqual(json.loads((output / "plan.json").read_bytes()), plan)
            with self.assertRaises(FileExistsError):
                rom.output_reference(output, b"wrong fixture", {})
            self.assertEqual((output / rom.REF_NAME).read_bytes(), b"synthetic fixture")


@unittest.skipUnless("MF006_ROM_TEST_INPUTS" in os.environ, "requires local pinned originals")
class PinnedOriginal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = json.loads(os.environ["MF006_ROM_TEST_INPUTS"])
        cls.inputs = [Path(p).read_bytes() for p in paths]

    def test_file_plan_and_no_live_claim(self):
        head, plan, receipt = rom.oracle(*self.inputs)
        self.assertEqual(head, self.inputs[2][:64])
        self.assertEqual(rom.digest(head), rom.HEAD_SHA)
        self.assertEqual((plan["path"], plan["offset"], plan["reference_offset"], plan["read_size"]),
                         (rom.ROM_PATH, 0, 0, 64))
        self.assertTrue(receipt["raw_packet_matches_mapped_file"])
        self.assertFalse(receipt["live_system_executed"])
        self.assertFalse(receipt["native_bytes_observed"])
        self.assertEqual(receipt["release"], "NO_GO")

    def test_single_byte_change_in_each_pinned_input(self):
        for i in range(4):
            altered = self.inputs[:]
            altered[i] = bytes([altered[i][0] ^ 1]) + altered[i][1:]
            with self.subTest(input=i), self.assertRaisesRegex(ValueError, "SHA-256"):
                rom.oracle(*altered)

    def test_wrong_same_role_bytes(self):
        for i in (1, 2, 3):
            altered = self.inputs[:]
            altered[i] = altered[i][1:] + altered[i][:1]
            with self.subTest(input=i), self.assertRaisesRegex(ValueError, "SHA-256"):
                rom.oracle(*altered)


if __name__ == "__main__":
    unittest.main()
