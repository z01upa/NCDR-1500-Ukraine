"""Unit/receipt contracts only. The two cold boots are run by the CLI."""
import json
from pathlib import Path
import struct
import tempfile
import unittest

import guest_optical_013 as o


class ResultContract(unittest.TestCase):
    def test_little_endian_schema(self):
        words = [0] * o.RESULT_WORDS
        words[0], words[5], words[16] = o.MAGIC, 1, 1
        words[32:36] = [28, 2048, 30, 2048]
        words[40:44] = [130865, 78, 130865, 78]
        words[56:61] = [0, 0, 192, 78, 0]
        words[106:109] = [16, 32, 1]
        h, roots, files, windows, trace = o.unpack_result(
            struct.pack(f"<{len(words)}I", *words))
        self.assertEqual(h["magic"], o.MAGIC)
        self.assertEqual(roots[0], [28, 2048, 30, 2048])
        self.assertEqual(files[0], [130865, 78, 130865, 78])
        self.assertEqual(windows, [[0, 0, 192, 78, 0]])
        self.assertEqual(trace, [[16, 32, 1]])

    def test_incomplete_observation(self):
        with self.assertRaisesRegex(ValueError, "result size"):
            o.unpack_result(bytes(o.RESULT_WORDS * 4 - 1))

    def test_inconsistent_measurement_count(self):
        raw = bytearray(o.RESULT_WORDS * 4)
        struct.pack_into("<I", raw, 5*4, 129)
        with self.assertRaisesRegex(ValueError, "result count"):
            o.unpack_result(raw)

    def test_wrong_medium_rejected_before_guest(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "not-the-original.iso"
            p.write_bytes(b"standalone negative control component")
            with self.assertRaisesRegex(ValueError, "exact read-only CD_7184"):
                o.media_pin(p)


class EvidenceContract(unittest.TestCase):
    def setUp(self):
        self.r = json.loads((o.HERE/"OPTICAL-GUEST-013.json").read_bytes())

    def test_recovery_is_fresh_actual_read_and_matches(self):
        n, e = (self.r[k] for k in ("guest_initial_mounted", "guest_empty_then_insert"))
        self.assertIsNone(n["empty_before_insert"])
        self.assertEqual(e["empty_before_insert"]["backend_read_bytes"], 0)
        self.assertEqual(e["empty_before_insert"]["sense_key_asc_ascq"], [2, 58, 0])
        self.assertEqual(n["windows"], e["windows"])
        self.assertEqual(n["files"], e["files"])
        self.assertEqual(n["guest_read10_sectors"], e["guest_read10_sectors"])
        self.assertEqual(n["backend_write_bytes"], e["backend_write_bytes"])

    def test_causal_and_scoped_native_intake(self):
        w = self.r["guest_initial_mounted"]["windows"][-1]
        s = self.r["stock_fea_handoff"]
        self.assertEqual(w["name"], "BNLZ.FEA")
        self.assertEqual(w["read"], s["packed_bytes"])
        self.assertEqual(w["sha256"], s["packed_sha256"])
        self.assertTrue(s["outside_captured_sector_window_rejected"])
        self.assertTrue(s["read_from_guest_memory_only"])
        self.assertFalse(self.r["oem_cdfs_mounted"])
        self.assertFalse(self.r["live_windows_ce"])
        self.assertFalse(self.r["live_w32a_descriptor"])
        self.assertFalse(self.r["live_atlas"])
        self.assertEqual(self.r["new_acceptance_criteria"], [])


if __name__ == "__main__":
    unittest.main()
