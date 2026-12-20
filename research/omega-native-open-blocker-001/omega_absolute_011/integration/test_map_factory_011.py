"""Independent orchestration controls, not simulations of Siemens services."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest

import map_factory_011 as m


class IntegrationTests(unittest.TestCase):
    def test_original_nav_is_independent_of_author_and_sh4(self):
        p=m.plan("navigation")
        self.assertEqual(set(p),{"navigation"})
        self.assertEqual(p["navigation"]["after"],[])
        self.assertNotIn("toolchain_root",p["navigation"]["inputs"])

    def test_campaign_has_real_h26_handoffs(self):
        p=m.plan("campaign")
        self.assertEqual(set(p),{"h26","navigation","sh4","atlas","road","resources","cross-profile"})
        for dest in ("atlas","road","resources"):
            self.assertEqual(p[dest]["after"],["h26"])
        self.assertEqual(p["sh4"]["after"],[])

    def test_compiler_does_not_require_qemu_nor_original(self):
        p=m.plan("compiler")
        self.assertEqual(set(p),{"h26","road","resources","cross-profile"})
        for row in p.values():
            self.assertNotIn("toolchain_root",row["inputs"])
            self.assertNotIn("benelux",row["inputs"])

    def test_reader_rejects_misleading_duplicate_fields(self):
        with self.assertRaises(m.Refused):
            m.strict_load(b'{"release":"NO_GO","release":"GO"}')
        with self.assertRaises(m.Refused):
            m.strict_load(b'{"confidence":NaN}')

    def test_no_path_traversal_record(self):
        self.assertFalse(m.safe_key("../unrelated"))
        self.assertFalse(m.safe_key("/etc/passwd"))
        self.assertFalse(m.safe_key("foo//bar"))
        self.assertTrue(m.safe_key("private.NON_DRIVABLE/role.private.jsonl"))

    def test_file_pin_and_alias_negative(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"target"
            q=Path(tmp)/"link"
            p.write_bytes(b"x")
            q.symlink_to(p)
            with self.assertRaises(m.Refused):
                m.file_record(q)
            with self.assertRaises(m.Refused):
                m.pinned(p,"0"*64)
            q.unlink()
            q.hardlink_to(p)
            with self.assertRaises(m.Refused):
                m.file_record(p)

    def test_output_tree_refuses_optical_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp)
            (t/"no.ISO").write_bytes(b"ordinary test text, not a real image\n")
            with self.assertRaises(m.Refused):
                m.tree_inventory(t,output=True)

    def test_compare_checks_actual_product_even_when_receipt_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=(Path(tmp)/(n+".NON_DRIVABLE") for n in ("A","B"))
            receipt={"schema":m.SCHEMA,"profile":"held","release":m.NO_GO,"gates_promoted":[],"stages":{}}
            for d in (a,b):
                d.mkdir()
                (d/m.REPORT).write_bytes(m.obj_bytes(receipt))
                (d/"product").write_bytes(b"source bytes")
            self.assertEqual(m.compare(a,b)["identical_files"],2)
            (b/"product").write_bytes(b"altered")
            with self.assertRaises(m.Refused):
                m.compare(a,b)
            with self.assertRaises(m.Refused):
                m.compare(a,a)

    def test_no_replace_even_at_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=(Path(tmp)/n for n in ("a","b"))
            a.mkdir(); b.mkdir()
            (b/"keep").write_bytes(b"existing")
            with self.assertRaises(OSError):
                m.publish(a,b)
            self.assertEqual((b/"keep").read_bytes(),b"existing")
            self.assertTrue(a.is_dir())

    def test_release_guard_has_no_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            q=Path(tmp)/"new.NON_DRIVABLE"
            s=io.StringIO()
            with contextlib.redirect_stdout(s):
                rc=m.main(["release-guard","--output",str(q)])
            self.assertEqual(rc,3)
            self.assertIs(m.strict_load(s.getvalue())["installable"],False)
            self.assertFalse(q.exists())


if __name__=="__main__":
    unittest.main()
