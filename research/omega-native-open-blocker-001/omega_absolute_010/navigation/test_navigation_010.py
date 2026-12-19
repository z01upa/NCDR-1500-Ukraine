"""Independent host reference/negative tests; no stock result can come from fixtures."""
from __future__ import annotations

import struct
import unittest

from native_address_chain_010 import (N, bin_value, exact_matches, label, single_trie_terminal)
from turn_filter_010 import labels, oracle, source_arms


class TurnInputsTests(unittest.TestCase):
    def test_wire_masks_are_plus4_plus5_not_plus2_plus3(self):
        edge=(0x0318, 0xfe802815, 2, 9, 70)
        self.assertEqual(source_arms(((0,1),),(edge,)),
                         [(0,1,(0x80,0xFE),0x0318)])

    def test_two_exclusion_reasons_are_independent(self):
        wire=((0,0,(4,0),0x300),(1,1,(0,0),0x200),(2,0,(0,0),0x200))
        self.assertEqual(oracle(wire,2), (3,[(True,True),(False,False),(False,True)]))
        self.assertEqual(oracle(wire,2,only_mask=True)[0],1)
        self.assertEqual(oracle(wire,2,only_direction=True)[0],2)

    def test_orientation_and_slot_are_distinct(self):
        wire=((0,1,(2,4),0x300),(1,0,(1,2),0x300),(2,0,(0,0),0x300))
        self.assertEqual(oracle(wire,2)[0],1)
        self.assertEqual(oracle(wire,2,reverse_mask_side=True)[0],0)
        self.assertEqual(oracle(wire,0)[0],2)
        self.assertIn("wrong_side_changes_matrix",labels(wire,2))

    def test_all_mask_profile_excludes_every_tested_arm_without_route_claim(self):
        wire=tuple((i,i%2,(255,255),0x300) for i in range(7))
        for slot in range(len(wire)):
            self.assertEqual(oracle(wire,slot)[0],127)

    def test_given_direction_is_not_same_as_current_end(self):
        self.assertEqual(oracle(((0,0,(0,0),0x100),),0)[0],1)
        self.assertEqual(oracle(((0,1,(0,0),0x100),),0)[0],0)

    def test_no_anchor_out_of_physical_bounds(self):
        for w, i in (((),0), (((0,0,(0,0),0),),1),
                     (((0,0,(0,0),0),),-1), (((0,0,(0,0),0),)*9,7)):
            with self.subTest(w=w,i=i),self.assertRaises(ValueError):
                oracle(w,i)


class OriginalTrieTests(unittest.TestCase):
    @staticmethod
    def nodes(a=65,b=66):
        return (N.pack(42,1,2,0,2)+N.pack(a,0,0,0,1)+N.pack(b,0,0,1,1))

    def test_machine_index_consumes_prefix_only(self):
        self.assertEqual(single_trie_terminal(self.nodes(),b"ALLOWS_ONLY_PREFIX",2),(0,1))
        self.assertEqual(single_trie_terminal(self.nodes(),b"B",2),(1,1))

    def test_never_silently_choose_unknown_or_missing_terminal(self):
        self.assertEqual(single_trie_terminal(self.nodes(),b"C",2),(None,0))
        with self.assertRaises(ValueError):
            single_trie_terminal(self.nodes()+b"x",b"A",2)

    def test_duplicate_ordinal_ambiguity_is_not_first_win(self):
        with self.assertRaises(ValueError):
            single_trie_terminal(self.nodes(a=65,b=65),b"A",2)

    def test_exact_labels_require_complete_field_pad(self):
        self.assertEqual(label(b"A\0\0"), b"A")
        with self.assertRaises(ValueError):
            label(b"A\0B")


class AddressReferenceTests(unittest.TestCase):
    def test_record_order_negative_bounds_and_parity(self):
        d={0x1001:([0,1],[(20,2),(19,1)],[8,8]),
           0x2002:([2,3],[(1,100),(0,0)],[9,0])}
        self.assertEqual(exact_matches(d,9),[(0,0x1001,1),(1,0x2002,0)])
        self.assertEqual(exact_matches(d,8),[(0,0x1001,0),(1,0x2002,0)])
        self.assertEqual(exact_matches(d,101),[])

    def test_quantization_of_two_overlapping_real_case_shapes(self):
        self.assertEqual(bin_value(20,2,9),5)
        self.assertEqual(bin_value(19,1,9),4)
        self.assertEqual(bin_value(1,7,4),4)

    def test_nonzero_wrong_parity_cannot_be_numeric_even_with_numeric_containment(self):
        self.assertEqual(exact_matches({1:([0,3],[(20,2),(0,0)],[8,0])},9),[])
        self.assertEqual(exact_matches({1:([0,3],[(20,2),(0,0)],[8,0])},2),[(0,1,0)])


if __name__=="__main__":
    unittest.main()
