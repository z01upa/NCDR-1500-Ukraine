"""House-authored synthetic headers; no actual executable is produced or run."""
from pathlib import Path
import struct
import unittest

import rom_probe_pe_preflight as pre

PE = 0x80
OPT = PE+24
SEC = OPT+224


def fixture(names=sorted(pre.EXPECTED), library=b"COREDLL.dll"):
    data = bytearray(0x600)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, PE)
    data[PE:PE+4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, PE+4, 0x1a6, 2, 0, 0, 0, 224, 2)
    struct.pack_into("<H", data, OPT, 0x10b)
    struct.pack_into("<I", data, OPT+16, 0x1000)
    struct.pack_into("<HH", data, OPT+48, 2, 12)
    struct.pack_into("<II", data, OPT+56, 0x3000, 0x200)
    struct.pack_into("<H", data, OPT+68, 9)
    struct.pack_into("<III", data, OPT+92, 16, 0, 0)
    struct.pack_into("<II", data, OPT+104, 0x2000, 40)
    for i, sec in enumerate(((b".text",0x1000,0x200,0x60000020),
                             (b".idata",0x2000,0x400,0xc0000040))):
        nm, va, raw, flags = sec
        struct.pack_into("<8sIIIIIIHHI", data, SEC+40*i, nm,
                         0x200,va,0x200,raw,0,0,0,0,flags)
    struct.pack_into("<5I", data, 0x400, 0x2060, 0, 0, 0x2040, 0x2090)
    data[0x440:0x441+len(library)] = library + b"\0"
    at = 0x4d0
    for i, name in enumerate(names):
        if type(name) is int:
            ptr = 0x80000000 | name
        else:
            b = b"\0\0" + name.encode("ascii") + b"\0"
            data[at:at+len(b)] = b
            ptr = at - 0x400 + 0x2000
            at += len(b)
        struct.pack_into("<I", data, 0x460+4*i, ptr)
        struct.pack_into("<I", data, 0x490+4*i, ptr)
    assert at <= len(data)
    return data


class Probes(unittest.TestCase):
    def test_exact_ordinary_profile_no_promotion(self):
        a = pre.metadata(fixture())
        self.assertTrue(a["named_probe_profile_matches"])
        self.assertEqual(a["subsystem_version_declared"], [2, 12])
        self.assertFalse(a["accepted_gate_01"] or a["executable_loaded_or_run"])
        self.assertEqual(a["release"], "NO_GO")

    def test_wrong_machine_or_subsystem(self):
        for off, v, err in ((PE+4, 0x14c, "SH-4"), (OPT+68, 3, "Windows CE"),
                            (OPT, 0x20b, "PE32"), (PE+22, 0x2002, "application")):
            with self.subTest(off=off):
                a = fixture()
                struct.pack_into("<H", a, off, v)
                with self.assertRaisesRegex(ValueError, err):
                    pre.metadata(a)

    def test_non_code_entry_excluded(self):
        a = fixture()
        struct.pack_into("<I", a, OPT+16, 0x2000)
        with self.assertRaisesRegex(ValueError, "entry"):
            pre.metadata(a)

    def test_readonly_apis_cannot_infer_ordinal_exports(self):
        q = set(pre.EXPECTED)-{"ReadFile"}
        x = pre.metadata(fixture(sorted(q)+[717]))
        self.assertFalse(x["named_probe_profile_matches"])
        self.assertEqual(x["unresolved_coredll_ordinals"], ["#717"])
        self.assertEqual(x["ordinary_probe_names_absent_or_ordinal_only"], ["ReadFile"])

    def test_exact_pinned_receipt_can_resolve_documented_api_only(self):
        proof = Path(__file__).with_name("ROM-PROBE-COREDLL-EXPORTS.json").read_bytes()
        q = sorted(pre.EXPECTED - {"ReadFile"})
        x = pre.metadata(fixture(q+[170]), proof)
        self.assertEqual(x["coredll_pinned_public_ordinal_matches"], {"#170": "ReadFile"})
        self.assertTrue(x["profile_matches_with_pinned_ordinal_map"])
        self.assertFalse(x["named_probe_profile_matches"] or x["accepted_gate_01"])
        y = pre.metadata(fixture(q+[174]), proof)  # not in this source's profile
        self.assertEqual(y["unresolved_coredll_ordinals"], ["#174"])
        self.assertFalse(y["profile_matches_with_pinned_ordinal_map"])
        with self.assertRaisesRegex(ValueError, "unmatched pinned"):
            pre.metadata(fixture(q+[170]), proof+b" ")

    def test_unexpected_import_and_desktop_library_separated(self):
        x = pre.metadata(fixture(sorted(pre.EXPECTED|{"WriteFile"})))
        self.assertEqual(x["other_named_coredll_imports_for_review"], ["WriteFile"])
        self.assertFalse(x["named_probe_profile_matches"])
        self.assertFalse(pre.metadata(fixture(library=b"KERNEL32.dll"))["named_probe_profile_matches"])

    def test_bad_import_range_not_interpreted(self):
        a = fixture()
        struct.pack_into("<I", a, OPT+104, 0x21fe)
        with self.assertRaisesRegex(ValueError, "directory RVA"):
            pre.metadata(a)

    def test_raw_section_alias_rejected(self):
        a = fixture()
        struct.pack_into("<I", a, SEC+40+20, 0x200)
        with self.assertRaisesRegex(ValueError, "aliased"):
            pre.metadata(a)

    def test_nonterminated_directory_rejected(self):
        a = fixture()
        a[0x414:0x428] = a[0x400:0x414]
        struct.pack_into("<I", a, 0x414+12, 0x2050)
        a[0x450:0x45a] = b"DUMMY.dll\0"
        with self.assertRaisesRegex(ValueError, "unterminated bounded import directory"):
            pre.metadata(a)

    def test_invalid_import_ordinal_high_bits_rejected(self):
        with self.assertRaisesRegex(ValueError, "invalid import ordinal"):
            pre.metadata(fixture([0x10042]))


if __name__ == "__main__":
    unittest.main()
