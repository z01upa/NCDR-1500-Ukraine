from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from public_manifest import FILENAME, manifest


class PublicSourceManifest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_deterministic_includes_nested_sources_not_itself(self):
        (self.root / "z").mkdir()
        (self.root / "z/a.py").write_bytes(b"pass\n")
        (self.root / "b.md").write_bytes(b"notice\n")
        (self.root / FILENAME).write_text("{}")
        m = manifest(self.root)
        self.assertEqual(list(m["files"]), ["b.md", "z/a.py"])
        self.assertEqual(m["files"]["z/a.py"]["sha256"], sha256(b"pass\n").hexdigest())
        self.assertEqual(m["release"], "NO_GO")

    def test_reject_private_or_opaque_payloads(self):
        for name, data in (("map.iso", b""), ("rom.json", b"\0text"), ("backup.txt", b"PK\x03\x04"),
                           ("invalid.md", bytes([255]))):
            file = self.root / name
            file.write_bytes(data)
            with self.assertRaises(ValueError):
                manifest(self.root)
            file.unlink()

    def test_reject_symlink_even_to_local_source(self):
        (self.root / "guide.md").write_bytes(b"ok\n")
        (self.root / "link.md").symlink_to("guide.md")
        with self.assertRaises(ValueError):
            manifest(self.root)


if __name__ == "__main__":
    unittest.main()
