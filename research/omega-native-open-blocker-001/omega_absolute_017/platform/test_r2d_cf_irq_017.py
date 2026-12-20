import json
from pathlib import Path
import struct
import unittest

import oem_dependencies_017 as oem
import r2d_cf_irq_017 as testbench

R = json.loads(Path(__file__).with_name("R2D-CF-IRQ-017.json").read_bytes())
CASES = {r[0]: r for r in testbench.CASES}
# Not a captured IDENTIFY payload. Minimal authored bytes exercise parser
# logic; the real QEMU positive is separately observed and hashed.
PAYLOAD = struct.pack("<H", 0x85c0) + bytes(510)


def row(key):
    return dict(R["common_observations"][key]["observed_words"])


class ContractTests(unittest.TestCase):
    def test_correct_window_delivers_r2d_event(self):
        name = "correct_fpga_and_device_enable"
        self.assertEqual(testbench.check_trial(row(name),PAYLOAD,CASES[name])["irq_events"],["0x220"])

    def test_board_mask_cannot_succeed_without_irq(self):
        name = "correct_fpga_and_device_enable"
        wrong = row(name)
        wrong["interrupts_total"] = 0
        with self.assertRaisesRegex(ValueError,"causality"):
            testbench.check_trial(wrong,PAYLOAD,CASES[name])

    def test_pending_after_unmask_is_not_a_reissued_command(self):
        name = "unmask_already_pending_command"
        good = row(name)
        self.assertEqual(testbench.check_trial(good,PAYLOAD,CASES[name])["events_before_late_unmask"],0)
        good["commands_sent"] = 2
        with self.assertRaisesRegex(ValueError,"IDENTIFY"):
            testbench.check_trial(good,PAYLOAD,CASES[name])

    def test_wrong_board_mask_has_no_irq_even_with_good_data(self):
        name = "wrong_fpga_card_detect_mask"
        r = row(name)
        self.assertEqual(testbench.check_trial(r,PAYLOAD,CASES[name])["identify_bytes"],512)
        r["event_first"] = 0x220
        with self.assertRaisesRegex(ValueError,"unexpected event"):
            testbench.check_trial(r,PAYLOAD,CASES[name])

    def test_device_disable_is_distinct_negative(self):
        name = "actual_device_nien_asserted"
        r = row(name)
        self.assertEqual(testbench.check_trial(r,PAYLOAD,CASES[name])["irq_events"],[])
        r["device_nien_write"] = 0
        with self.assertRaisesRegex(ValueError,"causality"):
            testbench.check_trial(r,PAYLOAD,CASES[name])

    def test_alternate_status_without_ack_requires_second_entry(self):
        name = "alternate_status_then_primary_ack"
        r = row(name)
        self.assertEqual(testbench.check_trial(r,PAYLOAD,CASES[name])["irq_events"],["0x220","0x220"])
        r["primary_status_ack"] = 0
        with self.assertRaisesRegex(ValueError,"acknowledge"):
            testbench.check_trial(r,PAYLOAD,CASES[name])

    def test_no_device_cannot_be_mislabeled_as_a_masked_event(self):
        name = "no_atapi_device"
        r = row(name)
        self.assertFalse(testbench.check_trial(r,bytes(512),CASES[name])["drive_present"])
        with self.assertRaisesRegex(ValueError,"no-device negative"):
            testbench.check_trial(r,PAYLOAD,CASES[name])

    def test_oem_numeric_event_is_not_expected_r2d_encoding(self):
        name = "correct_fpga_and_device_enable"
        r = row(name)
        r["event_first"] = 0x300
        with self.assertRaisesRegex(ValueError,"unexpected event"):
            testbench.check_trial(r,PAYLOAD,CASES[name])

    def test_incomplete_identification_rejected(self):
        name = "correct_fpga_and_device_enable"
        with self.assertRaisesRegex(ValueError,"IDENTIFY"):
            testbench.check_trial(row(name),PAYLOAD[:-2],CASES[name])

    def test_flatview_only_system_space_no_overlap(self):
        prefix = 'FlatView #0\n AS "memory", root: system\n'
        blocks = (
            "  04000000-0400003f (prio 0, i/o): r2d-fpga\n",
            "  04000001-0400002f (prio 0, i/o): duplicate\n",
        )
        r = testbench.flatview(prefix + blocks[0] + 'FlatView #1\n AS "I/O", root: io\n' + blocks[1])
        self.assertEqual(r["r2d_fpga_irq_mask"]["region"],"r2d-fpga")
        with self.assertRaisesRegex(ValueError,"ambiguous physical map"):
            testbench.flatview(prefix+"".join(blocks))

    def test_empty_machine_and_strict_oem_apertures(self):
        missing = 'FlatView #0\n AS "memory", root: system\n No rendered FlatView\n'
        testbench.board_contract(testbench.flatview(missing),"none")
        mp = {k:dict(v) for k,v in R["r2d_physical_map"].items()}
        testbench.board_contract(mp,"r2d")
        mp["oem_atapi_control_aperture"]["region"] = "unproved"
        with self.assertRaisesRegex(ValueError,"OEM range"):
            testbench.board_contract(mp,"r2d")

    def test_oem_graph_preserves_independent_rom_and_atapi_branches(self):
        axes = oem.paths("same_oem_route_or_atlas",oem.NODES)
        self.assertLess(axes.index("separate_oem_atapi_transport_and_event"),axes.index("same_oem_cdfs_hfsd"))
        self.assertIn("same_oem_filesys_and_w32a",oem.paths("exact_oem_rom_open_read_close_reopen",oem.NODES))
        self.assertNotIn("separate_oem_atapi_transport_and_event",
                         oem.paths("exact_oem_rom_open_read_close_reopen",oem.NODES))
        self.assertNotIn("exact_oem_rom_open_read_close_reopen",axes)

    def test_unknown_dependency_and_cycle_fail_closed(self):
        for pred, message in ((("b",),"missing dependency"), (("a",),"cycle")):
            with self.subTest(pred=pred), self.assertRaisesRegex(ValueError,message):
                oem.paths("a", {"a":(pred,"",())})

    def test_committed_runtime_scope_and_fixture_pins(self):
        self.assertEqual(R["r2d_vm_runs"],36)
        self.assertEqual(R["empty_machine_queries"],2)
        self.assertEqual(R["status"],oem.RELEASE)
        self.assertFalse(R["cold_oem_windows_ce"])
        self.assertFalse(R["live_w32a"])
        self.assertFalse(R["live_data_manager"])
        self.assertEqual(R["new_gate_credits"],[])
        self.assertEqual(R["fixture"]["source_sha256"],testbench.path_sha(testbench.FIXTURE))
        for v in testbench.PINS.keys() & R["qemu_versions"].keys():
            self.assertEqual(R["qemu_versions"][v]["binary_sha256"],testbench.PINS[v])


if __name__ == "__main__":
    unittest.main()
