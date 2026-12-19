"""Portable negative controls plus validation of the recorded evidence scopes."""
import json
from pathlib import Path
import unittest

from qemu_atapi_matrix_008 import decode_mode, mode, read_cd

HERE = Path(__file__).parent


class TestTransport(unittest.TestCase):
    def test_exact_stock_cdb(self):
        self.assertEqual(mode(0, alloc=16).hex(), "5a0000000000000010000000")

    def test_cdb_distinguishes_current_saved_dbd_subpage(self):
        first = mode(1)
        self.assertEqual(first[2] & 0x3f, 1)
        self.assertEqual(mode(1, control=3)[2], 0xc1)
        self.assertEqual(mode(1, dbd=True)[1], 8)
        self.assertEqual(mode(1, subpage=1)[3], 1)
        self.assertEqual(mode(1, alloc=8)[8], 8)

    def test_bound_rejects_not_a_valid_selector(self):
        for kwargs in [{"page":64},{"page":1,"control":4},{"page":1,"subpage":256}]:
            with self.subTest(**kwargs), self.assertRaises(ValueError):
                mode(**kwargs)

    def test_read_cd_user_payload_two_frames(self):
        self.assertEqual(read_cd(77809,2).hex(), "be0800012ff1000002100000")
        with self.assertRaises(ValueError):
            read_cd(3,0)

    def test_complete_and_truncated_header(self):
        good = bytes.fromhex("000e7000000000000106000500000000")
        self.assertEqual(decode_mode(good)["returned_page"],1)
        self.assertEqual(decode_mode(good[:8])["declared_total_bytes"],16)
        for bad in [good[:7],good[:9],good[:-1],good+b"\0",good[:7]+b"\x01"+good[8:]]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                decode_mode(bad)

    def test_conflicting_ready_and_medium_not_collapsed(self):
        for name in ["ATAPI-BENELUX-008.json","ATAPI-RAW-008.json"]:
            x=json.loads((HERE/name).read_text())
            self.assertFalse(x["guest_cpu_executed"])
            self.assertFalse(x["cdfs_mounted"])
            self.assertEqual(x["backend_write_bytes"],0)
            self.assertEqual(x["system_acceptance"],[])
            m=x["mode_controls"]
            self.assertEqual(m["page01_full"]["parsed"]["medium_type"],0x70)
            self.assertEqual(m["exact_stock_page00"]["request_sense"]["asc"],0x24)
            self.assertEqual(m["exact_stock_page00"]["result"]["bytes_received"],0)
            r=x["read_controls"]
            self.assertEqual(r["read10"]["sha256"],r["read_cd_user_payload"]["sha256"])
            self.assertNotEqual(r["one_block_shift"]["sha256"],r["read10"]["sha256"])
            self.assertEqual(r["leadout_lba"],r["capacity_blocks"])

    def test_native_metadata_never_confers_rom_handle(self):
        x=json.loads((HERE/"STOCK-STORAGE-008.json").read_text())
        self.assertEqual(x["acceptance_group_a_passed"],[])
        self.assertFalse(x["live_w32a_file_open_read"])
        r=x["rom"]
        self.assertFalse(r["file_handle_created"])
        self.assertEqual(r["actual_offline_nk_rom_metadata"]["logical_size"],6663)
        self.assertEqual(r["actual_invalid_files_ordinal"]["returned"],0)
        self.assertTrue(r["isolated_data_backend"]["no_bytes_written"])
        self.assertEqual(r["isolated_data_backend"]["offset_past_eof_returned"],0)
        c=x["cdfs"]
        self.assertEqual(c["actual_data_branch_codes"],[1,3,5,7])
        self.assertEqual(c["selected_cases"]["0x70"]["classification"],"no_data_branch")
        self.assertFalse(c["device_io_or_cdfs_volume_opened"])


if __name__ == "__main__":
    unittest.main()
