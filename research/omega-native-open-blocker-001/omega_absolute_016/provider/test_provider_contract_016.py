import errno
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

import provider_contract_016 as p


class ProviderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="o16-provider-test-")
        cls.addClassCleanup(cls.tmp.cleanup)
        root = Path(cls.tmp.name).resolve()
        cls.original = p.fixture()
        arr = bytearray(cls.original)
        arr[p.FLIP] ^= 1
        cls.altered = bytes(arr)
        cls.exe = root / "probe"
        p.run_checked(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                       str(p.ROOT / "fileprobe_posix_016.c"), "-o", str(cls.exe)], cwd=root)
        cls.a, cls.base = p.run_fixture(cls.exe, root / "base", cls.original)
        cls.b, cls.swap = p.run_fixture(cls.exe, root / "replace", cls.original, cls.altered)
        cls.c, cls.short = p.run_fixture(cls.exe, root / "short", cls.original[:-1])

    def baseline(self, rows=None):
        return p.verify(self.base if rows is None else rows, session=self.a,
                        source=self.original, current_at_reopen=self.original, replaced=False)

    def swapped(self, rows=None):
        return p.verify(self.swap if rows is None else rows, session=self.b,
                        source=self.original, current_at_reopen=self.altered, replaced=True)

    def test_contenders_independent_and_lock_is_explicit(self):
        self.baseline()
        m = {r.name: r for r in self.base}
        self.assertEqual(m["open-contender"].ok, 1)
        self.assertEqual(m["flock-exclusive"].error, errno.EWOULDBLOCK)
        self.assertNotEqual(m["open-peer"].fd, m["open-primary"].fd)
        self.assertEqual(m["read-rest"].before, 64)
        self.assertEqual(m["read-peer"].before, 0)
        self.assertEqual(m["read-peer"].after, 11)

    def test_eof_closed_missing_and_negative_seek_are_distinct(self):
        self.baseline()
        m = {r.name: r for r in self.base}
        self.assertEqual((m["read-eof"].ok, m["read-eof"].count), (1, 0))
        self.assertEqual(m["read-closed"].error, errno.EBADF)
        self.assertEqual(m["open-missing"].error, errno.ENOENT)
        self.assertEqual(m["seek-before-start"].error, errno.EINVAL)
        self.assertEqual(m["seek-before-start"].after, p.FULL)

    def test_swap_changes_open_object_not_its_resident_bytes(self):
        a, b = self.swapped()
        self.assertEqual(a.data, self.original)
        self.assertEqual(b.data, self.altered)
        self.assertEqual(a.data[:p.PREFIX], b.data[:p.PREFIX])
        self.assertNotEqual(a.context.file_key[1:], b.context.file_key[1:])
        self.assertEqual(a.read_bound(a.context, p.FLIP, 1)[0] ^
                         b.read_bound(b.context, p.FLIP, 1)[0], 1)

    def test_counterexample_prefix_full_shape_pass_content_fails(self):
        with self.assertRaisesRegex(p.EvidenceError, f"content:read-reopen:{p.FLIP}"):
            p.verify(self.swap, session=self.b, source=self.original,
                     current_at_reopen=self.original, replaced=True)

    def test_short_read_rejected_even_at_real_eof(self):
        m = {r.name: r for r in self.short}
        self.assertEqual(m["read-rest"].count, p.FULL - p.PREFIX - 1)
        self.assertEqual((m["read-eof"].ok, m["read-eof"].count), (1, 0))
        with self.assertRaisesRegex(p.EvidenceError, "byte-count:read-rest"):
            p.verify(self.short, session=self.c, source=self.original,
                     current_at_reopen=self.original, replaced=False)

    def test_spliced_session_and_process_both_rejected(self):
        with self.assertRaisesRegex(p.EvidenceError, "trace-session"):
            self.baseline((*self.base[:-3], *self.swap[-3:]))
        with self.assertRaisesRegex(p.EvidenceError, "trace-session"):
            self.baseline((*self.base[:-1], replace(self.base[-1], pid=self.base[-1].pid + 1)))

    def test_same_content_distinct_open_generation(self):
        prior, reopened = self.baseline()
        self.assertEqual(prior.context.source_sha256, reopened.context.source_sha256)
        self.assertNotEqual(prior.context.generation, reopened.context.generation)
        with self.assertRaisesRegex(p.EvidenceError, "consumer-context-mismatch"):
            reopened.read_bound(prior.context, 0, p.PREFIX)

    def test_substituted_handle_or_offset_rejected(self):
        for i, row in enumerate(self.base):
            if row.name == "read-rest":
                break
        with self.assertRaisesRegex(p.EvidenceError, "handle-lineage:read-rest"):
            self.baseline(self.base[:i] + (replace(row, fd=row.fd + 23),) + self.base[i + 1:])
        with self.assertRaisesRegex(p.EvidenceError, "offset:read-rest"):
            self.baseline(self.base[:i] + (replace(row, before=row.before - 1),) + self.base[i + 1:])

    def test_wrong_oem_scope_and_wrong_content_do_not_publish_windows(self):
        a, _ = self.baseline()
        with self.assertRaisesRegex(p.EvidenceError, "consumer-context-mismatch"):
            a.read_bound(replace(a.context, scope="oem_w32a"), 0, p.PREFIX)
        with self.assertRaisesRegex(p.EvidenceError, "consumer-content-mismatch"):
            p.Snapshot(a.context, self.altered).read_bound(a.context, 0, p.PREFIX)

    def test_bounded_windows_only(self):
        a, _ = self.baseline()
        for offset, size in ((False, 1), (1, True), (-1, 1), (0, 0),
                             (p.FULL, 1), (p.FULL - 1, 2)):
            with self.subTest(offset=offset, size=size):
                with self.assertRaisesRegex(p.EvidenceError, "consumer-window-out-of-bounds"):
                    a.read_bound(a.context, offset, size)
        self.assertEqual(a.read_bound(a.context, p.FULL - 1, 1), self.original[-1:])

    def test_parser_strict_wire_count(self):
        raw = f"1 {'0'*32} 1 1 read-rest 1 3 6 7 1 1 0 64 65 2 ff\n".encode()
        with self.assertRaisesRegex(p.EvidenceError, "trace-count"):
            p.parse(raw)
        with self.assertRaisesRegex(p.EvidenceError, "trace-columns"):
            p.parse(b"short\n")

    def test_input_generation_distinct_from_offline_rom_witness(self):
        self.assertEqual(len(self.original), p.FULL)
        self.assertNotEqual(p.sha(self.original[:p.PREFIX]),
                            "4218763263bba92a61700b55546c581e7e7fd1286cb89245cf75505181a49553")
        self.assertNotEqual(p.sha(self.original),
                            "b34d0458dcc30cc9a130520969ba66a8de5f06e3d605b61540ebf3263328c77e")


if __name__ == "__main__":
    unittest.main()
