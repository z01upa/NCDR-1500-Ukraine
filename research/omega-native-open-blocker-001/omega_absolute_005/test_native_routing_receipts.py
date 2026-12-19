"""Independent fixture assertions and gates for published local-stage receipts.

These do not execute stock code; use native_junction.py and
native_colocation_storage.py with pinned original inputs for that.
"""
import json
from pathlib import Path
import struct
import unittest

from native_junction import SIDE_FLAGS, cost, heads, narrow, trunc, wire_rows

HERE = Path(__file__).resolve().parent


def edge(flags=0, left=0, right=0, length=229):
    return (flags, 0, left, right, length)


class HostOracleTests(unittest.TestCase):
    ds = [44] * 16
    ds[7] = 22
    bs = [x // 2 for x in ds]

    def test_five_proven_class5_categories_use_two_integer_steps(self):
        for k, native in enumerate((22, 22, 22, 18, 16)):
            with self.subTest(k=k):
                self.assertEqual(cost((5 << 3) | k, 658, self.ds, self.bs),
                                 (15, native, "class5_scaled_then_class3"))

    def test_class7_category_zero_and_nonzero_are_not_interchangeable(self):
        self.assertEqual(cost(7 << 3, 44, self.ds, self.bs), (2, 2, "ordinary"))
        self.assertEqual(cost((7 << 3) | 1, 44, self.ds, self.bs),
                         (2, 1, "class7_nonzero_category_uses_class3"))

    def test_unproven_or_missing_cost_domain_refuses(self):
        for flags, length in (((5 << 3) | 5, 658), (2 << 3, 0), (2 << 3, 0x100001)):
            with self.subTest(flags=flags, length=length):
                with self.assertRaisesRegex(ValueError, "unsupported cost domain"):
                    cost(flags, length, self.ds, self.bs)
        with self.assertRaisesRegex(ValueError, "zero native divisor"):
            cost(2 << 3, 10, [0] * 16, self.bs)

    def test_signed_division_and_masked_minimum(self):
        self.assertEqual((trunc(-7, 3), trunc(7, -3), trunc(-7, -3)), (-2, -2, 2))
        self.assertEqual((narrow(0), narrow(0x10000), narrow(0xffff)), (1, 1, 65535))

    def test_short_order_and_typed_foreign_opposite_allowed(self):
        raw = bytes([0x22, 0]) + struct.pack("<HH", 1, 0) + bytes(4)
        rows = [edge(SIDE_FLAGS[0]), edge(SIDE_FLAGS[1])]
        self.assertEqual(list(heads(raw, rows)), [(0, ((1, 0), (0, 1)))])

    def test_extended_head_retains_side_mask_and_skips_continuation(self):
        raw = bytes([5, 0x15, 0, 0]) + struct.pack("<5H", 4, 2, 0, 1, 3) + bytes(6)
        self.assertEqual(list(heads(raw, [edge()] * 5)), [
            (0, ((4, 1), (2, 0), (0, 1), (1, 0), (3, 1))),
        ])

    def test_local_endpoint_refuses_mismatches_and_foreign_aliases(self):
        raw = bytes([1, 0]) + bytes(8)
        for bad in (edge(left=1), edge(SIDE_FLAGS[0])):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "typed S5"):
                list(heads(raw, [bad]))

    def test_section_sizing(self):
        raw = bytearray(55)
        struct.pack_into("<HHHHH", raw, 16, 31, 1, 41, 1, 55)
        self.assertEqual(wire_rows(raw), (bytes(10), ((0, 0, 0, 0, 0),)))
        struct.pack_into("<H", raw, 24, 54)
        with self.assertRaisesRegex(ValueError, "physical S4/S5"):
            wire_rows(raw)


class PublishedReceiptTests(unittest.TestCase):
    def read(self, basename):
        return json.loads((HERE / basename).read_text())

    def test_native_blocks_do_not_promote_route(self):
        j = self.read("NATIVE-JUNCTION-COSTS.json")
        job = j["independent_integer_oracle_check_counts"]
        self.assertEqual(job["original_arm_speed_pairs"], 208)
        self.assertEqual(job["generic_leaf_extra_checks"], 208)
        self.assertEqual(job["genuine_cost_divergence"], 52)
        for edition in ("BNL", "SC"):
            self.assertEqual(j["originals"][edition]["tested_cut_count"], 8)
            for control in j["originals"][edition]["controls"]:
                self.assertTrue(control["native_mode8_geometry_match"])
                self.assertTrue(control["native_mode8_no_length_load"])
        for gate in ("live_provider", "set_destination", "stock_route",
                     "physical_voice_or_frame", "system_responses_substituted"):
            self.assertIs(j[gate], False)
        self.assertEqual(j["release"], "NO_GO")

    def test_native_storage_preserves_unproven_db_identity(self):
        c = self.read("NATIVE-COLOCATION-STORAGE.json")
        self.assertEqual(c["cold_constructor"]["observed_request_size_bytes"], 388)
        self.assertIn("00005808/4", c["cold_constructor"]["stop"])
        self.assertIs(c["cold_constructor"]["got_returned_allocation"], False)
        self.assertEqual(len(c["out_of_domain_controls"]), 3)
        self.assertEqual(len(c["same_stock_geometry_to_internal_position_storage"]), 3)
        for pos in c["same_stock_geometry_to_internal_position_storage"]:
            result = pos["result"]
            self.assertTrue(result["no_db_identity_populated"])
            self.assertEqual(result["native_get_roundtrip_sha256"], result["db_value_window_sha256"])
            self.assertEqual([x["slot"] for x in result["words"]], [11, 12, 13])
        self.assertIs(c["active_db_identity_injected"], False)
        self.assertIs(c["real_colocation_object"], False)
        self.assertIs(c["set_destination"], False)
        self.assertIs(c["stock_route"], False)
        self.assertEqual(c["release"], "NO_GO")

    def test_angle_contract_is_not_a_maneuver_claim(self):
        c = self.read("NATIVE-MANEUVER-ANGLES.json")
        self.assertEqual([f["route_record_offset"] for f in c["exported_angle_contract"]], [8, 12])
        self.assertEqual([[x["numeric_abi_value"] for x in r["angles"]] for r in c["analogs"]],
                         [[0, 999], [999, 998], [1000, 0x7fffffff]])
        for r in c["analogs"]:
            for a in r["angles"]:
                self.assertIs(a["nmi_replaces_exact_999_with_minus_1"], a["numeric_abi_value"] == 999)
        self.assertEqual([n["unsigned_index"] for n in c["unsigned_count_negatives"]], [3, 0xffffffff])
        self.assertFalse(c["angle_unit_or_vehicle_path_proved"])
        self.assertFalse(c["stock_route"] or c["voice"] or c["real_route_instance"])


if __name__ == "__main__":
    unittest.main()
