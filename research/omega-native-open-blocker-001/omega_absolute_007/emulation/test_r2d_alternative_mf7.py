"""Checks read artifacts; full-system reproductions live in the linked lab scripts."""
from pathlib import Path
import json
import struct
import unittest

from r2d_live_boundary_mf7 import parse as parse_map, LAYOUT
from r2d_optical_lifecycle_mf7 import read_command, PACKED, UNPACKED, FIRST_LBA
from r2d_video_mf7 import ppm_read, oracle, START_OP, RECT_ONLY, FB0, FB1, FRAME_LEN

HERE=Path(__file__).parent


def receipt(name):
    return json.loads((HERE/name).read_text())


class Basic(unittest.TestCase):
    def test_ppm_keeps_whitespace_valued_first_payload_byte(self):
        self.assertEqual(ppm_read(b"P6\n1 1\n255\n\x0a\x20\x07"),(1,1,b"\x0a\x20\x07"))

    def test_ppm_rejects_truncation_and_wrong_format(self):
        for b in (b"P3\n1 1\n255\n\x00\x00\x00",b"P6\n2 1\n255\n\x00\x00\x00"):
            with self.subTest(b=b):
                with self.assertRaises(ValueError):
                    ppm_read(b)

    def test_pixel_fixtures_are_not_interchangeable(self):
        a,b,r=oracle(FB0,16,START_OP)
        c,d,s=oracle(FB1,16,START_OP)
        e,_,t=oracle(FB0,16,RECT_ONLY)
        self.assertEqual((a,b),(c,d))
        self.assertEqual(len(a),FRAME_LEN)
        self.assertNotEqual(a,e)
        self.assertEqual(len({r,s,t}),3)
        self.assertEqual(sum(i!=j for i,j in zip(struct.iter_unpack("<H",a),struct.iter_unpack("<H",e),strict=True)),20)

    def test_protocol_uses_documented_big_endian_cdb(self):
        cmd=read_command(FIRST_LBA,7)
        self.assertEqual((len(cmd),cmd[0],int.from_bytes(cmd[2:6],"big"),int.from_bytes(cmd[7:9],"big")),
                         (12,0x28,77809,7))
        with self.assertRaises(ValueError):
            read_command(FIRST_LBA,0)

    def test_board_map_parser_rejects_conflicting_projection(self):
        text="".join(f"    {a:016x}-{b:016x} (prio 0, {k}): {n}\n" for n,(a,b,k) in LAYOUT.items())
        self.assertEqual(parse_map(text+text),LAYOUT)
        with self.assertRaises(ValueError):
            parse_map(text+"0000000004000001-000000000400003f (prio 0, i/o): r2d-fpga\n")


class ReplayReceipts(unittest.TestCase):
    def test_all_five_actual_control_outputs_remain_non_oem(self):
        d=receipt("ALT-R2D-VIDEO.json")
        c=d["cases"]
        self.assertEqual(len(c),5)
        self.assertEqual(c["present_raster"]["pixels"],c["fallback_raster"]["pixels"])
        self.assertEqual(c["without_start_bit"]["pixels"],c["zero_pitch_rejected"]["pixels"])
        self.assertEqual(c["selection_is_other_buffer"]["vram0_sha256"],c["present_raster"]["vram0_sha256"])
        self.assertNotEqual(c["selection_is_other_buffer"]["pixels"],c["present_raster"]["pixels"])
        self.assertNotEqual(c["without_start_bit"]["pixels"],c["present_raster"]["pixels"])
        self.assertFalse(d["atlas_frame"])
        self.assertFalse(d["opened_oem_image"])
        self.assertFalse(d["iso_created"])

    def test_original_physical_media_changes_are_not_a_live_file_read(self):
        d=receipt("ALT-R2D-OPTICAL.json")
        self.assertEqual((d["initial_read"]["p80_stored_sha256"],d["read_after_reinsert"]["p80_stored_sha256"]),
                         (PACKED,PACKED))
        self.assertEqual(d["read_after_reinsert"]["p80_independent_host_inflate_sha256"],UNPACKED)
        self.assertEqual(d["backend_write_bytes"],0)
        self.assertEqual([r["sense"]["asc"] for r in d["readiness_after_reinsert"][:-1]],[0x3a,0x28])
        x=d["genuine_atapi_mode_controls"]
        self.assertEqual((x["actual_sense"]["key"],x["actual_sense"]["asc"],x["actual_sense"]["ascq"]),
                         (5,0x24,0))
        self.assertEqual(x["independent_supported"]["bytes_received"],16)
        self.assertIn("not_oem",d["evidence_class"])
        for flag in ("cpu_executed","live_w32a","siemens_code_started","native_file_read",
                     "author_admitted","iso_created"):
            self.assertFalse(d[flag])

    def test_source_equivalence_not_mistaken_for_vm_equivalence(self):
        d=receipt("ALT-R2D-VIDEO-SOURCES.json")
        self.assertEqual(d["releases"]["10.0.13"]["matching_leaf_pins"],
                         d["releases"]["11.2.0"]["matching_leaf_pins"])
        self.assertFalse(d["executable_11_2_verified"])
        self.assertFalse(d["direct_stock_atlas_supported"])

    def test_observed_board_overlap_and_cold_handoff_boundary(self):
        d=receipt("ALT-R2D-LIVE-BOUNDARY.json")
        self.assertEqual(d["physical_map"]["r2d-fpga"]["first"],"0x4000000")
        self.assertEqual(d["physical_map"]["sm501.local"]["first"],"0x10000000")
        self.assertTrue(d["stock_ddi_vram_at_r2d_fpga"])
        for flag in ("stock_ready_mapping_observed","actual_oem_handoff_proved","oem_started","native_gate_advanced"):
            self.assertFalse(d[flag])

    def test_program_digest_matches_signed_package_receipt(self):
        d=receipt("ALT-TOOLCHAIN.json")
        self.assertEqual(len(d["packages"]),12)
        self.assertFalse(d["system_packages_modified"])
        self.assertEqual(d["qemu_system_sh4_sha256"],receipt("ALT-R2D-VIDEO.json")["qemu_executable_sha256"])


if __name__=="__main__":
    unittest.main()
