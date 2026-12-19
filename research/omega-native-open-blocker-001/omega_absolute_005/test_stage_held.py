import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from stage_held import NEW_MP0, exact_delta, gather, pin, sha


class HeldTests(unittest.TestCase):
    def test_exact_delta(self):
        self.assertEqual(exact_delta(b"abc", b"axc", [1]), (1,))
        with self.assertRaisesRegex(ValueError, "byte delta"):
            exact_delta(b"abc", b"axz", [1])

    def test_size_and_hash(self):
        self.assertEqual(pin(b"abc", sha(b"abc"), 3), b"abc")
        with self.assertRaisesRegex(ValueError, "SHA"):
            pin(b"axc", sha(b"abc"), 3)

    def test_wrong_archive(self):
        with TemporaryDirectory() as folder:
            bad = Path(folder, "bad.zip")
            bad.write_bytes(b"wrong")
            with self.assertRaisesRegex(ValueError, "archive"):
                gather(bad, bad, bad)

    @unittest.skipUnless(os.getenv("OMEGA005_TEST_INPUTS"), "provide exact local offline inputs")
    def test_real_frozen_assembly(self):
        files = [Path(p) for p in json.loads(os.environ["OMEGA005_TEST_INPUTS"])]
        resources, m = gather(*files)
        self.assertEqual(len(resources), 8)
        self.assertEqual(sha(resources["MP0"]), NEW_MP0)
        self.assertEqual(m["mp0_changed_offsets"], tuple(range(64, 69)))
        self.assertFalse(m["installable"])
        self.assertFalse(m["drivable"])
        self.assertFalse(m["native_registration_observed"])
        self.assertEqual(m["release"], "NO_GO")


if __name__ == "__main__":
    unittest.main()
