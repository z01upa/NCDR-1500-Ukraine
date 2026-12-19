"""Regression and negative controls for the detached full MP0 experiment."""
from __future__ import annotations

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zlib

import mp0_full_candidate as writer
import mp0_full_readback as reader

REPO = os.environ.get("MF005_REPO")


class FileBoundary(unittest.TestCase):
    def test_rejects_wrong_output_suffix(self):
        with TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError, "disabled laboratory"):
                writer.write_candidate(Path(d)/"BNLZ.MP0", b"not a map")

    def test_never_overwrites_an_old_experiment(self):
        with TemporaryDirectory() as d:
            p = Path(d)/writer.OUTPUT_NAME
            writer.write_candidate(p,b"original")
            with self.assertRaises(FileExistsError):
                writer.write_candidate(p,b"update")
            self.assertEqual(p.read_bytes(),b"original")

    def test_no_output_symlink(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            target = root/"target"
            target.write_bytes(b"exact")
            (root/writer.OUTPUT_NAME).symlink_to(target)
            with self.assertRaises(FileExistsError):
                writer.write_candidate(root/writer.OUTPUT_NAME,b"replacement")
            self.assertEqual(target.read_bytes(),b"exact")

    def test_audit_rejects_changed_input_file(self):
        with TemporaryDirectory() as d:
            p = Path(d)/"input"
            p.write_bytes(b"one")
            with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
                writer.read_exact(p,writer.sha(b"two"),3)
            with self.assertRaisesRegex(ValueError,"type or extent"):
                reader.regular(p,2)

    def test_audit_refuses_different_replicas_before_decoding(self):
        with self.assertRaisesRegex(ValueError,"separately produced"):
            reader.audit(b"base",b"first",b"second")

    def test_refuse_duplicate_public_evidence_keys(self):
        with self.assertRaisesRegex(ValueError,"duplicate JSON"):
            reader.json_strict(b'{"file": 1, "file": 2}')

    def test_refuse_another_archive_before_member_decode(self):
        with TemporaryDirectory() as d:
            p = Path(d)/"archive"
            with p.open("wb") as f:
                f.truncate(11_637_626)
            with self.assertRaisesRegex(ValueError,"frozen MF002 archive"):
                reader.archive_inputs(p)

    def test_parcel_inflate_extent_and_trailing_bytes(self):
        content = b"M"*128
        compressed = zlib.compress(content)
        self.assertEqual(reader.inflate(compressed,128),content)
        with self.assertRaisesRegex(ValueError,"oversize"):
            reader.inflate(compressed,127)
        with self.assertRaisesRegex(ValueError,"concatenated"):
            reader.inflate(compressed+b"extra",128)


@unittest.skipUnless(REPO, "set MF005_REPO to the campaign checkout")
class FrozenControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base = Path(REPO)
        cls.old = (base/writer.SOURCE).read_bytes()
        cls.new,cls.r = writer.build(base)

    def test_exact_complete_candidate_and_record(self):
        self.assertEqual(writer.sha(self.new),reader.CANDIDATE)
        self.assertEqual(reader.exact_delta(self.old,self.new),[64,65,66,67,68])
        self.assertEqual(self.new[94:],self.old[94:])
        self.assertFalse(self.r["native_file_open_tested"])

    def test_outside_version_byte_changes_refused(self):
        for off in (32,48,69,90,94,114,len(self.new)-1):
            with self.subTest(offset=off):
                bad=bytearray(self.new)
                bad[off] ^= 1
                with self.assertRaisesRegex(ValueError,"five-byte"):
                    reader.exact_delta(self.old,bytes(bad))

    def test_wrong_version_does_not_qualify_same_edit_positions(self):
        bad=bytearray(self.new)
        bad[68]=ord("4")
        with self.assertRaisesRegex(ValueError,"edition or graph bytes"):
            reader.exact_delta(self.old,bytes(bad))

    def test_nonidentical_source_pin_is_never_accepted(self):
        with patch.object(writer,"SOURCE_SHA","0"*64):
            with self.assertRaisesRegex(ValueError, "input SHA-256 mismatch"):
                writer.build(Path(REPO))

    def test_standalone_wire_counts_and_metrics(self):
        result,_ = reader.audit(self.old,self.new,self.new)
        self.assertEqual((result["decoded_parcels"],result["physical_s5_words"],result["physical_s7"]),
                         (82,116090,44204))
        self.assertFalse(result["native_accepted"])
        self.assertIsNone(result["dependency_binding"])


if __name__ == "__main__":
    unittest.main()
