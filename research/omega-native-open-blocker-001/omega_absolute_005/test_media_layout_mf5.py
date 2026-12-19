"""Synthetic byte-field/record tests; no full ISO image written or generated."""
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from media_layout_mf5 import (
    BLOCK, POWERISO_PAD, Extent, Reader, audit_image, both, describe_nonzero_gap,
    dir_record, interval_audit, offset_witness, parse_inputs, path_component,
    path_table, read_dir, validate_path_trees,
)
from hashlib import sha256


def paired(n, width):
    return n.to_bytes(width, "little") + n.to_bytes(width, "big")


def path_row(raw_name, lba, parent, endian):
    return bytes([len(raw_name), 0]) + lba.to_bytes(4, endian) + parent.to_bytes(2, endian) + raw_name + bytes(len(raw_name) % 2)


def directory_row(name, lba, length, flags=2):
    record = bytearray(33 + len(name) + (len(name) % 2 == 0))
    record[0] = len(record)
    record[2:10] = paired(lba, 4)
    record[10:18] = paired(length, 4)
    record[25] = flags
    record[28:32] = paired(1, 2)
    record[32] = len(name)
    record[33:33 + len(name)] = name
    return bytes(record)


def stock_table(endian, lba=31):
    return path_row(b"\0", 28, 1, endian) + path_row(b"DB", lba, 1, endian)


class PrimitiveChecks(TestCase):
    def test_both_endian_copies_cross_check(self):
        self.assertEqual(both(paired(351121, 4), 0, 4), 351121)
        with self.assertRaisesRegex(ValueError, "replicas"):
            both(b"\x01\0\0\x02", 0, 2)

    def test_path_table_type_l_and_m_equivalent(self):
        a = path_table(stock_table("little"), "little", "ascii", 100)
        b = path_table(stock_table("big"), "big", "ascii", 100)
        self.assertEqual(a, b)
        validate_path_trees(a, {(): Extent(28, 2048), ("DB",): Extent(31, 2048)})
        self.assertNotEqual(a, path_table(stock_table("big", 33), "big", "ascii", 100))

    def test_wrong_table_directory_alias_rejected(self):
        t = path_table(stock_table("little"), "little", "ascii", 100)
        with self.assertRaisesRegex(ValueError, "directory traversal disagree"):
            validate_path_trees(t, {(): Extent(28, 2048), ("DB",): Extent(32, 2048)})

    def test_future_parent_rejected(self):
        raw = path_row(b"\0", 28, 1, "little") + path_row(b"DB", 31, 2, "little")
        with self.assertRaisesRegex(ValueError, "parent index"):
            path_table(raw, "little", "ascii", 100)

    def test_directory_record_zero_pad_and_sequence(self):
        raw = directory_row(b"DB", 31, BLOCK)
        self.assertEqual(dir_record(raw, 100).extent, Extent(31, BLOCK))
        with self.assertRaisesRegex(ValueError, "directory identifier pad"):
            dir_record(raw[:-1] + b"X", 100)
        with self.assertRaisesRegex(ValueError, "outside declared volume"):
            dir_record(raw, 30)

    def test_multi_extent_rejected(self):
        raw = directory_row(b"ABC", 40, 511, 0x80)
        with self.assertRaisesRegex(ValueError, "multi-extent"):
            dir_record(raw, 100)

    def test_path_version_and_case_equivalence(self):
        self.assertEqual(path_component(b"CDROM.TOC;1", "ascii", False), ("CDROM.TOC", "1"))
        self.assertEqual(path_component("cdrom.toc".encode("utf-16-be"), "utf-16-be", False),
                         ("CDROM.TOC", None))
        with self.assertRaisesRegex(ValueError, "unreviewed"):
            path_component(b"../CDROM.TOC", "ascii", False)

    def test_directory_nonzero_gap_rejected(self):
        r = directory_row(b"\0", 1, BLOCK) + directory_row(b"\1", 1, BLOCK)
        data = bytes(BLOCK) + r + bytes(BLOCK - len(r) - 1) + b"A"
        with self.assertRaisesRegex(ValueError, "nonzero record-padding"):
            read_dir(Reader(BytesIO(data), len(data)), Extent(1, BLOCK), 2)

    def test_filler_branch_observation_is_not_authentication(self):
        data = bytes(BLOCK) + POWERISO_PAD + b"X" + bytes(BLOCK-1)
        self.assertIsNone(describe_nonzero_gap(Reader(BytesIO(data), len(data)), 0, 1))
        self.assertTrue(describe_nonzero_gap(Reader(BytesIO(data), len(data)), 1, 2)
                        ["matches_poweriso_text_followed_only_by_zero_padding"])
        self.assertFalse(describe_nonzero_gap(Reader(BytesIO(data), len(data)), 2, 3)
                         ["matches_poweriso_text_followed_only_by_zero_padding"])

    def test_interval_accounting_and_overlap(self):
        self.assertEqual(interval_audit([("paths", 2, 3), ("data", 4, 8)], 9),
                         ([(0, 2), (3, 4), (8, 9)], {"paths": 1, "data": 4}))
        with self.assertRaisesRegex(ValueError, "physical overlap"):
            interval_audit([("paths", 2, 5), ("data", 4, 8)], 9)

    def test_same_length_one_byte_perturbation_is_negative_control(self):
        block = b"xABCDEF" + bytes(BLOCK - 7)
        stream = bytes(BLOCK) + block
        e = Extent(1, BLOCK)
        expect = {"offset_in_member": 1, "bytes": 6, "expected_extent_lba": 1,
                  "sha256": sha256(b"ABCDEF").hexdigest()}
        host = lambda: Reader(BytesIO(stream), len(stream))
        self.assertTrue(offset_witness(host(), e, expect)["one_byte_prior_same_length_rejected"])
        expect["offset_in_member"] = 2
        with self.assertRaisesRegex(ValueError, "wrong bytes"):
            offset_witness(host(), e, expect)

    def test_unknown_or_duplicate_id_rejected_before_read(self):
        for args in (["7190=not_read"], ["7184=a", "7184=b"], ["7184="]):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, "bad/duplicate/unknown"):
                parse_inputs(args)

    def test_wrong_original_rejected_before_descriptor_parse(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "not-an-image.bin"
            p.write_bytes(bytes(20 * BLOCK))
            with self.assertRaisesRegex(ValueError, "original pin"):
                audit_image(p, "7184")
