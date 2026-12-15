import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from ncdr_mac import evidence as ev


class Evidence(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)
        self.p = self.d / "sample.py"
        self.p.write_bytes(b"def f(a): pass\n")

    def test_record(self):
        out = self.d / "out"; out.write_bytes(b"hello")
        a = ev.record(self.d, "inspect", self.p, out, command=["ncdr", "x y"])
        b = ev.record(self.d, "inspect", self.p)
        self.assertNotEqual(a["EXPERIMENT_ID"], b["EXPERIMENT_ID"])
        self.assertEqual(a, json.loads(Path(a["RECORD_PATH"]).read_text()))
        self.assertEqual(a["INPUT_SHA256"], hashlib.sha256(self.p.read_bytes()).hexdigest())
        self.assertEqual(a["OUTPUT_SHA256"], hashlib.sha256(b"hello").hexdigest())
        self.assertEqual(a["OUTPUT_SIZE"], 5)
        self.assertEqual(a["REPRODUCTION_COMMAND"], "ncdr 'x y'")

    def test_interruption(self):
        with patch.object(ev.os, "fsync", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                ev.record(self.d, "inspect", self.p)
        self.assertEqual(list(self.d.iterdir()), [self.p])
        self.assertTrue(ev.record(self.d, "inspect", self.p))

    def test_zip_plan(self):
        archive = self.d/"data.zip"
        base = self.d/"old"; base.mkdir()
        (base/"sample.py").write_bytes(self.p.read_bytes())
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("sample.py", b"import unknown_dep\ndef f(a,b): pass\n")
            z.writestr("copy.py", self.p.read_bytes())
        rows = ev.import_plan(archive, base)["actions"]
        self.assertEqual(rows[0]["action"], "DUPLICATE")
        self.assertEqual(rows[1]["action"], "CONFLICT_KEEP_BOTH")
        self.assertEqual(rows[1]["api_removed"], ["f(a)"])
        self.assertIn("unknown_dep", rows[1]["dependencies_to_check"])
        self.assertFalse((base/"copy.py").exists())

    def test_reject_bad_paths(self):
        for names in [["../a"], ["/a"], ["a", "A"], ["C:/a"], ["a\\b"]]:
            p = self.d/"bad.zip"
            with zipfile.ZipFile(p, "w") as z:
                for name in names: z.writestr(name, "a")
            with self.assertRaises(ValueError): ev.inventory(p)

    def test_archive_link(self):
        p = self.d/"bad.zip"
        with zipfile.ZipFile(p, "w") as z:
            info = zipfile.ZipInfo("link")
            info.external_attr = 0o120755 << 16
            z.writestr(info, "target")
        with self.assertRaises(ValueError): ev.inventory(p)

    def test_bounded(self):
        with patch.object(ev, "MAX_BYTES", 2):
            with self.assertRaises(ValueError): ev.inventory(self.d)
        linked = self.d/"link"
        linked.symlink_to(self.p)
        with self.assertRaises(ValueError): ev.inventory(self.d)

    def test_determinism(self):
        self.assertEqual(ev.inventory(self.d), ev.inventory(self.d))
        self.assertEqual(ev.inventory(self.p)["count"], 1)
