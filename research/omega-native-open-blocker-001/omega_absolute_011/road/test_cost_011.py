from collections import Counter
import struct
import unittest

from cost_conservative_011 import KNOWN_CONSTANT_OPTIONS, NATIVE_INPUT_LIMIT, Policy, name_for
from original_s5_masks_011 import measure


P=Policy((81,18,110,81),(40,9,55,40),(29,29,2,5,33,29,29,4,24,28),16)


class Cost(unittest.TestCase):
    def test_actual_positive_generic(self):
        self.assertEqual(P.merge_deltas(104,96),(0,0,0,0))
        self.assertEqual([P.pack(w)[1] for w in (104,96,200)],[6,5,11])

    def test_minimum_breaks_generic_additivity(self):
        self.assertEqual(P.pack(4),(1,1,1,1))
        self.assertEqual(P.merge_deltas(4,4),(-1,-1,-1,-1))

    def test_all_constants_are_edge_count_not_equivalent(self):
        for mode in range(4):
            values=[P.pack(w)[mode] for w in (104,96,200)]
            for option in KNOWN_CONSTANT_OPTIONS:
                self.assertEqual([P.score(x,option) for x in values],[1,1,1])
            for option in range(7):
                self.assertEqual(P.score(values[0],option)+P.score(values[1],option),
                                 P.score(values[2],option))

    def test_native_wrap_remains_narrow(self):
        # The independent formula should not promote to host unbounded
        # integers if a future divisor creates a valid uint16 wrap.
        q=Policy((1,1,1,1),(0,0,0,0),P.selectors,16)
        self.assertEqual(q.pack(65536),(1,1,1,1))

    def test_word_boundary_refuses_invalid_values(self):
        for x in (True,0,-4,NATIVE_INPUT_LIMIT+1):
            with self.subTest(value=x),self.assertRaisesRegex(ValueError,"word domain"):
                P.pack(x)

    def test_profile_artifact_names_are_distinct(self):
        self.assertNotEqual(name_for("strict"),name_for("generic-four"))
        with self.assertRaisesRegex(ValueError,"profile"):
            name_for("live")


def tiny(flags=0x300,head_b=1,a_mask=0,b_mask=0,physical_b_end=1):
    s4=bytes([1])+bytes(9)+bytes([head_b])+bytes(9)
    s5=struct.pack("<H4BHHI",flags,0,0,a_mask,b_mask,0,physical_b_end,100)
    header=bytearray(46)
    struct.pack_into("<5H",header,16,46,2,46+20,1,46+20+14)
    return header+s4+s5


class OriginalMaskCensus(unittest.TestCase):
    def test_actual_two_typed_sides(self):
        result=Counter()
        measure(tiny(head_b=17),result)
        self.assertEqual(result["checked_local_s4_s5_bindings"],2)
        self.assertEqual(result["raw_both_zero"],1)
        self.assertEqual(result["head_degree_1"],2)

    def test_raw_masks_not_auto_normalized(self):
        result=Counter()
        measure(tiny(head_b=17,a_mask=255,b_mask=71),result)
        self.assertEqual(result["raw_s5_unequal_endpoint_bytes"],1)
        self.assertEqual(result["raw_both_ff"],0)

    def test_wrong_local_side_not_accepted(self):
        with self.assertRaisesRegex(ValueError,"typed S4/S5 local bind"):
            measure(tiny(head_b=1),Counter())

    def test_stale_actual_endpoint_not_accepted(self):
        with self.assertRaisesRegex(ValueError,"typed S4/S5 local bind"):
            measure(tiny(head_b=17,physical_b_end=0),Counter())

    def test_bad_catalogue_span_rejected(self):
        raw=tiny(head_b=17)
        struct.pack_into("<H",raw,24,67)
        with self.assertRaisesRegex(ValueError,"S4/S5 range"):
            measure(raw,Counter())


if __name__=="__main__":
    unittest.main()

