import unittest

import sh4_conformance_011 as sh


class NumericOracle(unittest.TestCase):
    @staticmethod
    def alu(a, b, count):
        return dict(zip(sh.ALU_FIELDS, sh.alu_words(a, b, count), strict=True))

    def test_unsigned_carry_borrow_boundaries(self):
        row = self.alu(0xffffffff, 0, 0)
        self.assertEqual((row["add0"], row["carry0"], row["add1"], row["carry1"]),
                         (0xffffffff, False, 0, True))
        row = self.alu(0, 0, 0)
        self.assertEqual((row["sub0"], row["borrow0"], row["sub1"], row["borrow1"]),
                         (0, False, 0xffffffff, True))

    def test_signed_overflow_is_independent_from_unsigned_carry(self):
        row = self.alu(0x7fffffff, 1, 0)
        self.assertEqual((row["carry0"], row["addv"], row["add_overflow"]),
                         (False, 0x80000000, True))
        row = self.alu(0x80000000, 1, 0)
        self.assertEqual((row["borrow0"], row["subv"], row["sub_overflow"]),
                         (False, 0x7fffffff, True))
        self.assertEqual((row["cmp_hi"], row["cmp_gt"]), (True, False))

    def test_negative_multiple_of_32_is_not_no_shift(self):
        negative = self.alu(0x80000001, 0, -32)
        positive = self.alu(0x80000001, 0, 32)
        self.assertEqual((negative["shad"], negative["shld"]), (0xffffffff, 0))
        self.assertEqual((positive["shad"], positive["shld"]), (0x80000001, 0x80000001))

    def test_signed_and_unsigned_multiply_can_share_low_not_high(self):
        row = self.alu(0xffffffff, 3, 0)
        self.assertEqual((row["signed_mul_lo"], row["signed_mul_hi"]), (0xfffffffd, 0xffffffff))
        self.assertEqual((row["unsigned_mul_lo"], row["unsigned_mul_hi"]), (0xfffffffd, 2))

    def test_byte_lane_mutation_held_out_from_oracle(self):
        _, good = sh.memory_words(sh.SCRATCH_WORD)
        _, flipped = sh.memory_words(sh.SCRATCH_WORD ^ 0x80)
        self.assertEqual(good, bytes.fromhex("fd2ac391750be2a9"))
        self.assertEqual(flipped, bytes.fromhex("7d2ac391750be2a9"))
        self.assertNotEqual(good, flipped)

    def test_mac_divergence_does_not_replace_the_documented_oracle(self):
        symbols = {"fixture_bsr_site": 0x1000, "fixture_jsr_site": 0x2000, "fixture_other": 0x3000}
        groups = sh.plan(symbols)
        differences = sh.repeated_first_word_pattern(groups)
        self.assertEqual([(r["word"], sh.signed(r["expected_u32"], 32), r["observed_u32"])
                          for r in differences], [
            ("flash/alias/low", -2001, 7569), ("flash/alias/high", -1, 0),
            ("sdram/alias/low", -782, 289), ("sdram/alias/high", -1, 0),
        ])
        expected = dict(groups["mac"])
        self.assertEqual(expected["flash/distinct/low"], expected["flash/alias/low"])
        self.assertEqual(expected["sdram/distinct/low"], expected["sdram/alias/low"])
        self.assertEqual(expected["flash/alias/Rm_and_Rn_delta"], 8)

    def test_comparison_rejects_missing_words(self):
        with self.assertRaisesRegex(ValueError, "not every result word"):
            sh.mismatch({"ordinary": [("word", 5)]}, ())
        self.assertEqual(sh.mismatch({"ordinary": [("word", 5)]}, (5,)), [])


if __name__ == "__main__":
    unittest.main()
