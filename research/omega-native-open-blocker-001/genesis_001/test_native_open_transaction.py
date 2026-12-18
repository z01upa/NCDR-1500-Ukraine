"""H26 receipt regression and mutation checks; synthetic bytes are test-only."""
import copy
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

import native_open_transaction as g


EVIDIR = Path(__file__).resolve().parent.parent / "h26_process"
if not (EVIDIR / "TRANSACTION.json").exists():
    EVIDIR = Path(__file__).resolve().parent


class Validation(unittest.TestCase):
    def setUp(self):
        self.receipts = g.anchor(EVIDIR)

    def test_exact_published_receipts_only(self):
        r = g.run(EVIDIR)
        self.assertEqual(r["state"], "RECEIPT_ONLY")
        self.assertEqual((r["physical_files_verified_here"], r["gate_passes"]), (0, 0))
        self.assertEqual(len(r["baseline_lab_members"]), 8)
        self.assertEqual(len(r["inventory_only_not_in_h26"]), 15)
        self.assertEqual(r["gates"]["7_AUTHOR_GEOMETRY"]["status"], "ISOLATED_CONTROL_ONLY")
        self.assertIsNone(r["host_control_mp0"])
        self.assertEqual(g.canonical(r), g.canonical(g.run(EVIDIR)))

    def test_cannot_stage_on_public_receipts(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "out"
            with self.assertRaisesRegex(ValueError, "receipt-only"):
                g.run(EVIDIR, output=out)
            self.assertFalse(out.exists())

    def test_forged_live_status_cannot_promote_gates(self):
        for item, key in (("NATIVE-STREET.json", "provider_opened"),
                          ("TRANSACTION.json", "native_accepted")):
            with self.subTest(item=item), tempfile.TemporaryDirectory() as d:
                tmp = Path(d)
                for name in g.EVIDENCE:
                    updated = (EVIDIR / name).read_bytes()
                    if name == item:
                        obj = json.loads(updated)
                        obj[key] = True
                        updated = g.canonical(obj)
                    (tmp / name).write_bytes(updated)
                with self.assertRaisesRegex(ValueError, "untrusted receipt"):
                    g.run(tmp)

    def test_self_rehashed_wrong_member_cannot_promote(self):
        with tempfile.TemporaryDirectory() as d:
            h26 = Path(d)
            tx = copy.deepcopy(self.receipts["TRANSACTION.json"])
            for name, row in tx["resources"].items():
                val = f"not h26 {name}".encode()
                (h26 / row["file"]).write_bytes(val)
                row["sha256"], row["bytes"] = g.digest(val), len(val)
            (h26 / "H26-LAB-MANIFEST.json").write_bytes(g.canonical(tx))
            with self.assertRaisesRegex(ValueError, "local H26 manifest differs"):
                g.run(EVIDIR, h26)

    def test_refuse_symlinked_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / "INTEGRATED-PROOF.json").symlink_to(EVIDIR / "INTEGRATED-PROOF.json")
            with self.assertRaises(OSError):
                g.run(tmp)

    def test_synthetic_catalogue_envelope_and_mutated_offsets(self):
        # Only geometry-envelope checks, no digests, native execution, or stage credit.
        h = bytearray(114)
        h[:len(g.MARKER)] = g.MARKER
        struct.pack_into("<I",h,86,1)
        struct.pack_into("<4i",h,94,2,3,4,5)
        struct.pack_into("<H",h,112,1)
        catalogue = g.ENTRY.pack(2,3,4,5,142,46,46)
        raw = bytes(h) + catalogue + bytes(4) + bytes(46)
        receipt = dict(parcels=1, physical_data_bytes_after_catalogue=46,
                       max_logical_parcel=46, max_stored_parcel=46)
        self.assertEqual(g.structural_mp0(raw, receipt)["physical_payload_start"],142)
        broken = bytearray(raw)
        struct.pack_into("<I",broken,130,141)
        with self.assertRaisesRegex(ValueError,"invalid directory envelope"):
            g.structural_mp0(broken,receipt)

    def test_control_staging_and_existing_target_safety(self):
        # Synthetic payload accepted solely with a test mock of the private staging helper's pin.
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "probe"
            val = b"explicit synthetic unit test"
            r = g.gate_report(self.receipts, val, {"synthetic": True}, staged=True)
            with mock.patch.object(g, "MP0",g.digest(val)):
                g.stage(tmp,val,r)
                with self.assertRaises(FileExistsError):
                    g.stage(tmp,val,r)
            self.assertEqual({p.name for p in tmp.iterdir()}, {g.FIXTURE,g.AUDIT})
            self.assertEqual((tmp / g.FIXTURE).read_bytes(),val)
            self.assertEqual(json.loads((tmp / g.AUDIT).read_bytes())["gate_passes"],0)


if __name__ == "__main__":
    unittest.main()
