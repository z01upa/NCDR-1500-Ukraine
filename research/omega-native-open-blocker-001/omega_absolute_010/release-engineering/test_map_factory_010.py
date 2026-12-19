import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest

import map_factory_010 as m


class ReplayGuardCases(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)

    def put(self, name, bits=b"abc"):
        p = self.dir/name
        p.write_bytes(bits)
        return p

    def test_unambiguous_json(self):
        self.assertEqual(m.stable_json(m.parse(b'{"b":2,"a":1}')),
                         b'{\n  "a": 1,\n  "b": 2\n}\n')
        for raw in (b'{"a":1,"a":2}', b'{"x":-Infinity}', b'["not an object"]'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                m.parse(raw)

    def test_path_inventory_boundary(self):
        for key in ("../foo", "s4/../s5", "/abs", "x/", "x/.hidden y", "x//y"):
            self.assertFalse(m.path_key(key))
        self.assertTrue(m.path_key("private.NON_DRIVABLE/SH4-010.json"))

    def test_regular_file_not_link_or_fifo(self):
        raw = self.put("normal")
        a = self.dir/"hardlink"
        os.link(raw, a)
        with self.assertRaisesRegex(m.Refused, "unique"):
            m.record(raw, 20)
        a.unlink()
        a.symlink_to(raw)
        with self.assertRaisesRegex(m.Refused, "symbolic"):
            m.record(a,20)
        f = self.dir/"fifo"
        os.mkfifo(f)
        with self.assertRaisesRegex(m.Refused, "unique"):
            m.record(f,20)
        self.assertEqual(m.verified(raw, m.digest(b"abc"),3)[0]["bytes"], 3)

    def test_wrong_revision_header_fails_even_with_equal_length(self):
        p = self.put("ORIGINAL.iso", b"xxx")
        with self.assertRaisesRegex(m.Refused, "pinned input"):
            m.verified(p, m.digest(b"abc"), 3)

    def test_bounded_file_not_read_past_expected_extent(self):
        p = self.put("input", b"123456")
        with self.assertRaisesRegex(m.Refused, "bounded"):
            m.record(p, 5, keep=True)

    def test_forged_capsule_receipt_does_not_authorize_read(self):
        d = self.dir/"held.NON_DRIVABLE"
        d.mkdir()
        (d/m.H26_REPORT).write_bytes(m.stable_json({"inventory": {}, "lane":"h26","installable":False}))
        with self.assertRaisesRegex(m.Refused, "pinned input"):
            m.exact_capsule(d)

    def test_actual_atomic_destination_is_never_replaced(self):
        left, right = self.dir/"staged", self.dir/"held.NON_DRIVABLE"
        left.mkdir()
        (left/"new").write_bytes(b"new")
        right.mkdir()
        (right/"old").write_bytes(b"old")
        with self.assertRaises(OSError):
            m.atomic_publish(left,right)
        self.assertEqual((right/"old").read_bytes(),b"old")
        self.assertEqual((left/"new").read_bytes(),b"new")
        self.assertFalse((right/"new").exists())

    def test_verify_reads_both_trees(self):
        a,b = self.dir/"a",self.dir/"b"
        a.mkdir()
        b.mkdir()
        (a/"r").write_bytes(b"first")
        (b/"r").write_bytes(b"first")
        self.assertEqual(m.verify_result(a,b),1)
        (b/"r").write_bytes(b"later")
        with self.assertRaisesRegex(m.Refused,"different paths or bytes"):
            m.verify_result(a,b)

    def test_no_media_destination_or_release_success(self):
        with self.assertRaisesRegex(m.Refused,".NON_DRIVABLE"):
            m.absent_output(self.dir/"candidate.iso")
        with contextlib.redirect_stdout(io.StringIO()) as o:
            self.assertEqual(m.main(["release-guard","--output",str(self.dir/"NO.NON_DRIVABLE")]),3)
        self.assertEqual(m.parse(o.getvalue())["installable"],False)
        self.assertEqual(list(self.dir.iterdir()),[])


if __name__ == "__main__":
    unittest.main()
