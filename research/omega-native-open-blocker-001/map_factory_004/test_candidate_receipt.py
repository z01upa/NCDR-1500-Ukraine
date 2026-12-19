import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from candidate_receipt import compare, delta


class Isolation(unittest.TestCase):
    def test_exact_edit(self):
        self.assertEqual(delta(b"abc", b"abd", {2})["changed_offsets"], [2])

    def test_noop_or_other_field(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            delta(b"abc", b"abc", {2})
        with self.assertRaisesRegex(ValueError, "outside"):
            delta(b"abc", b"dbc", {2})

    def test_no_resize(self):
        with self.assertRaisesRegex(ValueError, "length"):
            delta(b"abc", b"ab", {2})

    def test_no_aliased_builds(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            a = d / "A" / "result"; b = d / "B" / "result"
            a.parent.mkdir(); b.parent.mkdir()
            a.write_bytes(b"sample")
            os.link(a, b)
            with self.assertRaisesRegex(ValueError, "separate"):
                compare("mp0-header", a, a, b)

    def test_different_builds_rejected(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            a = d / "A" / "result"; b = d / "B" / "result"
            a.parent.mkdir(); b.parent.mkdir()
            a.write_bytes(b"a"); b.write_bytes(b"b")
            with self.assertRaisesRegex(ValueError, "differ"):
                compare("fea-header", a, a, b)

    def test_wrong_graph_rejected(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            a = d / "A" / "result"; b = d / "B" / "result"
            a.parent.mkdir(); b.parent.mkdir()
            a.write_bytes(b"a"); b.write_bytes(b"a")
            with self.assertRaisesRegex(ValueError, "graph"):
                compare("mp0-header", a, a, b)


if __name__ == "__main__":
    unittest.main()
