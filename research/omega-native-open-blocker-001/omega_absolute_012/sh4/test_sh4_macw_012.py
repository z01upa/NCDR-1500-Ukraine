# SPDX-License-Identifier: MIT
import struct
import unittest

import sh4_macw_012 as m


class MACWOracle(unittest.TestCase):
    """Host oracle controls. The actual emulator replays are separate."""

    def test_signed_product_propagates_borrow_into_high(self):
        self.assertEqual(m.step(0,0,0,-87,23),(m.WORD32 - 2000,m.WORD32))
        self.assertEqual(m.step(0,4,0,2,-3),(m.WORD32-1,m.WORD32))

    def test_non_saturating_accumulator_wraps_across_width(self):
        self.assertEqual(m.step(0,0xfffffffd,m.WORD32,2,3),(3,0))
        self.assertEqual(m.step(0,0xfffffffd,0x7fffffff,2,3),(3,0x80000000))

    def test_saturating_positive_then_recovery_retains_marker(self):
        low, high=m.step(1,m.A_MAX-6,0,3,3)
        self.assertEqual((low,high),(m.A_MAX,1))
        self.assertEqual(m.step(1,low,high,-2,3),(m.A_MAX-6,1))

    def test_saturating_negative_then_recovery_retains_marker(self):
        low, high=m.step(1,m.A_MIN+3,0,-2,3)
        self.assertEqual((low,high),(1 << 31,1))
        self.assertEqual(m.step(1,low,high,2,3),((1 << 31)+6,1))

    def test_exact_signed_boundaries_are_not_overflow(self):
        self.assertEqual(m.step(1,m.A_MAX-9,0,3,3),(m.A_MAX,0))
        self.assertEqual(m.step(1,m.A_MIN+9,0,-3,3),(1 << 31,0))

    def test_saturating_arithmetic_does_not_accumulate_high_word(self):
        self.assertEqual(m.step(1,0x16,0x14680200,-2,4),(14,0x14680200))

    def test_identical_addresses_are_not_identical_register_indices(self):
        data=m.oracle(m.VECTORS[:1])
        self.assertEqual(data["signed-small/equal-addresses-distinct/step-1/macl"],7569)
        self.assertEqual(data["signed-small/equal-addresses-distinct/step-2/macl"],8098)
        self.assertEqual(data["signed-small/equal-addresses-distinct/step-2/rm_delta"],4)
        self.assertEqual(data["signed-small/same-register-flash/step-2/macl"],m.WORD32-2782)
        self.assertEqual(data["signed-small/same-register-flash/step-2/rm_delta"],8)

    def test_alias_only_hypothesis_changes_no_cursor_or_flag(self):
        doc=m.oracle(m.VECTORS)
        alt=m.oracle(m.VECTORS,read_both_before_increment=True)
        changed=[k for k in doc if doc[k]!=alt[k]]
        self.assertEqual(len(doc),800)
        self.assertEqual(len(changed),94)
        self.assertTrue(all("same-register" in k and k.rsplit("/",1)[-1] in ("mach","macl")
                            for k in changed))

    def test_fresh_control_is_not_reclassified_as_baseline(self):
        a=m.oracle(m.VECTORS,True)
        for case,count in ((m.BYTES_NEGATIVE,3),(m.MODE_NEGATIVE,16)):
            b=m.oracle(m.vectors_for(case),True)
            self.assertEqual(len([k for k in a if a[k]!=b[k]]),count)

    def test_observer_mismatch_from_invalid_cursor_is_not_known_alias_case(self):
        rows=m.VECTORS[:1]
        a=list(m.oracle(rows,True).values())
        a[2]=2
        d,_=m.compare(struct.pack(f"<{len(a)}I",*a),rows)
        self.assertFalse(d["matches_documented_completely"])
        self.assertFalse(d["matches_repeat_first_alias_model_completely"])
        self.assertIn("same-register-flash/rm_delta",d["different_by_group_and_field"])

    def test_documented_and_observed_models_remain_distinct(self):
        d=m.oracle(m.VECTORS[:1])
        ok,_=m.compare(struct.pack(f"<{len(d)}I",*d.values()),m.VECTORS[:1])
        self.assertTrue(ok["matches_documented_completely"])
        self.assertFalse(ok["matches_repeat_first_alias_model_completely"])

    def test_literal_table_contains_two_distinct_halfword_streams(self):
        line=m.table(m.VECTORS[:1]).splitlines()[-1]
        self.assertEqual(line.split()[-1],"0xffa9,0x17,0x11,0xffd2,0xffa9,0x11")


if __name__ == "__main__":
    unittest.main()
