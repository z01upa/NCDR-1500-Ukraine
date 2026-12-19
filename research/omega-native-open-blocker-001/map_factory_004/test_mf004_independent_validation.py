"""Finite synthetic negative controls for artifact validation, never native input."""
import hashlib
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import mf004_independent_validation as validation


class DetachedControls(unittest.TestCase):
    def setUp(self):
        self.mp0 = bytes(bytearray(128))
        self.fea = bytes(bytearray(520))
        mp0 = bytearray(self.mp0[:94])
        mp0[64:80] = validation.MP0_PROBE_OBSERVED_SLOT
        self.probe = bytes(mp0)
        fea = bytearray(self.fea)
        fea[:len(validation.FEA_PLAIN_MARKER)] = validation.FEA_PLAIN_MARKER
        fea[64:66] = validation.FEA_MAJOR_TEXT
        self.header = bytes(fea)
        p = patch.multiple(validation, MP0_BYTES=len(self.mp0),
                           MP0=hashlib.sha256(self.mp0).hexdigest(),
                           FEA_BYTES=len(self.fea), FEA=hashlib.sha256(self.fea).hexdigest())
        p.start()
        self.addCleanup(p.stop)

    @staticmethod
    def altered(data, position):
        victim = bytearray(data)
        victim[position] ^= 1
        return bytes(victim)

    def test_exact_allowed_fields_and_equal_outputs(self):
        a = validation.verify_mp0(self.mp0, self.probe, self.probe)
        b = validation.verify_fea(self.fea, self.header, self.header)
        self.assertEqual(a["allowlisted_difference_offsets"], list(range(64, 69)))
        self.assertEqual(b["allowlisted_difference_offsets"], [*range(13), 64, 65])
        self.assertIs(a["whole_mp0_candidate_compared"], False)
        self.assertTrue(b["scale_key_words_unchanged_from_mf003"])

    def test_clean_output_drift_rejected_even_inside_field(self):
        backwards = self.altered(self.probe, 64)
        with self.assertRaisesRegex(ValueError, "not two equal"):
            validation.verify_mp0(self.mp0, backwards, self.probe)
        with self.assertRaisesRegex(ValueError, "not two equal"):
            validation.verify_fea(self.fea, self.header, self.altered(self.header, 65))

    def test_identical_unauthorized_mp0_byte_changes_still_rejected(self):
        for pos in (0, 63, 70, 79, 80, 93):
            with self.subTest(pos=pos):
                c = self.altered(self.probe, pos)
                with self.assertRaisesRegex(ValueError, "defined"):
                    validation.verify_mp0(self.mp0, c, c)

    def test_both_wrong_fea_prefixes_rejected(self):
        for pos in (0, 11, 12, 13, 16, 32, 48, 64, 66, 84, 92, 140, 404, 519):
            with self.subTest(pos=pos):
                c = self.altered(self.header, pos)
                with self.assertRaisesRegex(ValueError, "unsupported/plain-field"):
                    validation.verify_fea(self.fea, c, c)

    def test_mp0_whole_graph_is_not_accepted_as_probe(self):
        c = self.probe + self.mp0[94:]
        with self.assertRaisesRegex(ValueError, "94-byte"):
            validation.verify_mp0(self.mp0, c, c)

    def test_matching_output_not_proof_of_exact_base(self):
        with self.assertRaisesRegex(ValueError, "frozen metric MP0"):
            validation.verify_mp0(self.altered(self.mp0, -1), self.probe, self.probe)
        with self.assertRaisesRegex(ValueError, "reference scale overlay"):
            validation.verify_fea(self.altered(self.fea, -1), self.header, self.header)

    def test_detached_file_alias_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            names = [Path(d) / f"p{i}" for i in range(6)]
            for name, data in zip(names, (self.mp0, self.probe, self.probe,
                                         self.fea, self.header, self.header), strict=True):
                name.write_bytes(data)
            receipt = validation.detached(*names)
            self.assertEqual(receipt["release"], "NO_GO")
            self.assertIs(receipt["native_accepted"], False)
            names[-1].unlink()
            names[-1].hardlink_to(names[-2])
            with self.assertRaisesRegex(ValueError, "aliased"):
                validation.detached(*names)
            names[-1].unlink()
            names[-1].symlink_to(names[-2])
            with self.assertRaisesRegex(ValueError, "unexpected file type"):
                validation.detached(*names)


class SourceSyntaxControls(unittest.TestCase):
    def test_strict_json_rejects_duplicate_nested_key(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validation.strict_json(b'{"nested":{"bytes":1,"bytes":2}}')

    def test_strict_json_rejects_nonfinite(self):
        with self.assertRaisesRegex(ValueError, "non-finite"):
            validation.strict_json(b'{"length":NaN}')

    def test_git_blob_domain_separates_length(self):
        self.assertEqual(validation.git_blob(b""), b"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")

    def test_directory_never_classed_as_blob(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaisesRegex(ValueError, "unexpected file type"):
            validation.inode(Path(d), stat.S_ISREG)


if __name__ == "__main__":
    unittest.main()
