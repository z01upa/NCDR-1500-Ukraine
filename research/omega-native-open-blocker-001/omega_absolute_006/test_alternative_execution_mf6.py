"""Offline verifiers for OMEGA 006 alternative execution receipts."""
from pathlib import Path
import json
import struct
import unittest

from cdfs_directory_mf6 import Record, dual, wide

R = Path(__file__).parent


class DirectoryWitness(unittest.TestCase):
    def load(self):
        return json.loads((R/"CDFS-OPTICAL-DIRECTORY.json").read_text())

    def test_eight_editions_match_real_primary_records(self):
        d = self.load()
        self.assertEqual(set(d["editions"]),{"7178","7182","7183","7184","7185","7186","7187","7188"})
        self.assertEqual(sum(e["total_stock_primary_matches"] for e in d["editions"].values()),200)
        for e in d["editions"].values():
            self.assertEqual(len({(r["parent"],r["key"]) for r in e["rows"]}),25)
            self.assertTrue(e["shifted_namespace_distinct"])
            self.assertTrue(e["different_name_rejected"])
            self.assertGreater(e["endian_copy_negative_steps"],0)
            self.assertTrue(all(n>0 for r in e["rows"] for n in r["stock_steps"]))

    def test_bnl_host_oracle_and_nonlive_evidence(self):
        d = self.load()
        control = d["editions"]["7184"]["bnl_p80_host_only"]
        self.assertEqual((control["derived_media_lba"],control["byte_in_first_sector"],
                          control["stored_bytes"],control["logical_bytes"]),(77809,736,12740,21578))
        self.assertEqual(control["host_raw_sha256"],"eeb1718fa726253866a3f5d50b7ce999b9bcfd2f02fd978053ecf6a24126dc2c")
        self.assertFalse(d["live_native_map_open"])
        self.assertFalse(d["live_native_rom_open"])
        self.assertEqual(d["release"], "NO_GO")

    def test_dual_endian_disagreement_not_guessed(self):
        self.assertEqual(dual(struct.pack("<I",68685)+struct.pack(">I",68685),0,4),68685)
        with self.assertRaisesRegex(ValueError,"disagree|mismatch"):
            dual(struct.pack("<I",68685)+struct.pack(">I",68686),0,4)

    def test_bounded_inputs_are_not_invented(self):
        with self.assertRaisesRegex(ValueError,"record size"):
            Record(b"\x01",0).check(2048)
        with self.assertRaisesRegex(ValueError,"no output terminator"):
            wide(b"A\x00")


class AlternateEvidence(unittest.TestCase):
    def test_qemu_c_leaf_isolated_optical_controls(self):
        d=json.loads((R/"ALT-OPTICAL-PRECHECK.json").read_text())
        a,b=(d["qemu_c_leaves"][v] for v in ("10.0.13","11.2.0"))
        self.assertEqual(a["cases"],b["cases"])
        self.assertEqual(a["leaf_source_sha256"],b["leaf_source_sha256"])
        obs=d["stock_native_packets"]
        self.assertEqual(len(obs),3)
        self.assertTrue(all(not r["issued_to_device"] for r in obs.values()))
        self.assertEqual(a["cases"]["stock_exact_current_page_zero"]["cdb_hex"],obs["mode_sense"]["packet_hex"])
        self.assertEqual(a["cases"]["stock_exact_current_page_zero"]["asc"],0x24)
        self.assertEqual(a["cases"]["supported_capabilities_current_short"]["bytes"],16)
        self.assertEqual(a["cases"]["supported_capabilities_full_length"]["bytes"],30)
        self.assertEqual(d["static_abi"]["cdfs_io_control"],13)
        self.assertFalse(d["genuine_handle"])
        self.assertFalse(d["native_cdfs_mount"])
        self.assertFalse(d["live_ce"])

    def test_qemu_board_incompatibility_not_an_oem_irq_witness(self):
        d=json.loads((R/"ALT-R2D-BOUNDARIES.json").read_text())
        self.assertEqual(d["stock_ddi_projected_physical_windows"],[0x05000000,0x04000000])
        self.assertTrue(d["r2d_fpga_conflicts_with_stock_ddi_vram_start"])
        for q in d["compared_versions"]:
            irq=q["isolated_c_source_irq"]
            self.assertEqual((irq["masked_all"],irq["only_wrong_mask_bit_0x40"],irq["cf_only"],
                              irq["cf_and_video"],irq["released_cf_keeps_video"],irq["both_released"]),
                             (0,0,14,14,11,0))
        self.assertFalse(d["guest_irq_observed"])
        self.assertFalse(d["atlas_surface_created"])
        self.assertFalse(d["model_passes_w32a_gate"])
        self.assertEqual(d["release"],"NO_GO")


if __name__=="__main__":
    unittest.main()
