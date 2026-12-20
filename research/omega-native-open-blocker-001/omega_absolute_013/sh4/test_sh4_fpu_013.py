# SPDX-License-Identifier: MIT
from dataclasses import replace
from fractions import Fraction
import struct
import unittest

import sh4_fpu_013 as single
import sh4_fpu_banks_013 as banks


class SingleOracleTest(unittest.TestCase):
    def test_ieee_midpoint_both_parities(self):
        half_ulp = Fraction(1, 1 << 24)
        self.assertEqual(single.encode(1+half_ulp,"RN"),0x3f800000)
        self.assertEqual(single.encode(1+3*half_ulp,"RN"),0x3f800002)
        self.assertEqual(single.encode(1+3*half_ulp,"RZ"),0x3f800001)
        self.assertEqual(single.encode(-1-3*half_ulp,"RN"),0xbf800002)
        self.assertEqual(single.encode(-1-3*half_ulp,"RZ"),0xbf800001)

    def test_exponent_carry_is_real(self):
        tie=2-Fraction(1,1 << 24)
        self.assertEqual(single.encode(tie,"RN"),0x40000000)
        self.assertEqual(single.encode(tie,"RZ"),0x3fffffff)

    def test_fused_is_not_split_under_either_rounding_mode(self):
        o=single.oracle(single.CASES)
        self.assertEqual(o["RN/positive-fused-cancellation/fmac"],0xa8800000)
        self.assertEqual(o["RZ/positive-fused-cancellation/fmac"],0xa8800000)
        self.assertEqual(o["RN/positive-fused-cancellation/fmul-fadd"],0)
        self.assertEqual(o["RZ/positive-fused-cancellation/fmul-fadd"],0xb3800000)
        self.assertEqual(o["RN/negative-fused-cancellation/fmac"],0x28800000)

    def test_integer_conversion_and_truncation(self):
        rules=single.oracle(single.CASES)
        self.assertEqual(rules["RN/tie-odd-below-positive/float"],0x4b800002)
        self.assertEqual(rules["RZ/tie-odd-below-positive/float"],0x4b800001)
        for mode in single.MODES:
            self.assertEqual(rules[f"{mode}/ftrc-positive-inexact/ftrc"],1)
            self.assertEqual(rules[f"{mode}/ftrc-negative-inexact/ftrc"],0xffffffff)
            self.assertEqual(rules[f"{mode}/ftrc-positive-below-one/ftrc"],0)
            self.assertEqual(rules[f"{mode}/ftrc-signed-minimum/ftrc"],0x80000000)

    def test_host_float_not_needed_for_boundaries(self):
        for positive in (0x00800000,0x3f7fffff,0x3f800000,0x41800201,0x7f7fffff):
            for word in (positive,positive|(1<<31)):
                self.assertEqual(single.encode(single.exact(word),"RN"),word)
                self.assertEqual(single.encode(single.exact(word),"RZ"),word)

    def test_scope_rejects_nonfinite_and_unsupported_words(self):
        for word in (0x00000001,0x7f800000,0x7fc00000,0x80000000):
            with self.subTest(word=word), self.assertRaises(ValueError):
                single.exact(word)
        with self.assertRaises(ValueError):
            single.encode(Fraction(1,1 << 127),"RN")
        with self.assertRaises(ValueError):
            single.encode(7,"RU")

    def test_witness_count_and_duplicate_input_rejected(self):
        self.assertEqual(len(single.oracle(single.CASES)),190)
        with self.assertRaises(ValueError):
            single.oracle(single.CASES[:1]*2)
        with self.assertRaises(ValueError):
            single.oracle((replace(single.CASES[0],integer=1<<31),))

    def test_strict_changed_input_stale_receipt_rejects(self):
        ref=single.oracle(single.CASES)
        new=single.oracle(single.changed_cases())
        self.assertEqual(single.changed_words(ref,new),[
            "RN/positive-fused-cancellation/fmac","RN/positive-fused-cancellation/fmul-fadd",
            "RZ/positive-fused-cancellation/fmac","RZ/positive-fused-cancellation/fmul-fadd"])
        raw=struct.pack(f"<{len(new)}I",*new.values())
        self.assertEqual(single.compare(raw,ref)[1]["mismatch_count"],4)
        self.assertEqual(single.compare(raw,new)[1]["mismatch_count"],0)
        with self.assertRaises(ValueError):
            single.compare(raw[:-1],new)


class BankOracleTest(unittest.TestCase):
    def test_declared_integer_matrix_and_dot(self):
        o=banks.oracle(banks.REFERENCE)
        for mode in single.MODES:
            # Independently calculated transform: (21,10,18,-3), then dot=50.
            self.assertEqual(tuple(o[f"{mode}/FTRV/out{i}"] for i in range(4)),
                             (0x41a80000,0x41200000,0x41900000,0xc0400000))
            self.assertEqual(o[f"{mode}/FIPR/dot"],0x42480000)
            self.assertEqual(o[f"{mode}/opposite-bank/fr0"],0x40400000)
            self.assertEqual(o[f"{mode}/visible-bank/fr0"],0xc1e80000)
            self.assertEqual(o[f"{mode}/visible-bank/fr15"],0x42ce0000)

    def test_exact_int32_double_encoding_and_widening(self):
        self.assertEqual(banks.exact_encode64(-33554431),0xc17ffffff0000000)
        self.assertEqual(banks.exact_encode64(single.exact(0xbf800003)),0xbff0000060000000)
        self.assertEqual(banks.exact64(0x3ff0000030000000),1+Fraction(3,1 << 24))
        with self.assertRaises(ValueError):
            banks.exact_encode64(Fraction(1,3))

    def test_width_change_and_rm_sensitive_double_to_single(self):
        o=banks.oracle(banks.REFERENCE)
        self.assertEqual(len(o),30)
        self.assertEqual(o["RN/FCNVDS/binary32"],0x3f800002)
        self.assertEqual(o["RZ/FCNVDS/binary32"],0x3f800001)
        self.assertEqual(o["RN/FTRC/from-binary64"],1)
        self.assertEqual(o["RZ/FTRC/from-binary64"],1)

    def test_matrix_change_does_not_corrupt_other_bank(self):
        a,b=map(banks.oracle,(banks.REFERENCE,banks.changed_fixture()))
        expected=sorted(f"{mode}/{k}" for k in ("FIPR/dot","FTRV/out3","opposite-bank/fr15") for mode in single.MODES)
        self.assertEqual(single.changed_words(a,b),expected)
        for mode in single.MODES:
            self.assertEqual(b[f"{mode}/FTRV/out3"],0xc0e00000) # -7, not -3
            self.assertEqual(b[f"{mode}/FIPR/dot"],0x42380000) # 46, not 50
            self.assertEqual(b[f"{mode}/visible-bank/fr15"],0x42ce0000)


if __name__=="__main__":
    unittest.main()
