import struct
import unittest
from tools.s4_field_291 import independent_candidates
from tools.s4_first_street_patch_plan import coordinate

class FieldSemanticsTests(unittest.TestCase):
    def test_authentic_layout_degree_one_does_not_expose_second_word(self):
        self.assertEqual(independent_candidates(bytes.fromhex("01183a01230122012501")),[314])
        self.assertEqual(independent_candidates(bytes.fromhex("1138220078006d017900")),[34])

    def test_two_and_five_activate_plus_four_in_distinct_positions(self):
        self.assertEqual(independent_candidates(bytes.fromhex("22102500260006000300")),[37,38])
        self.assertEqual(independent_candidates(bytes.fromhex("651c1895cd01ce01870088008500a500a0019901")),[461,462,135,136,133])

    def test_candidate_words_apply_low_twelve(self):
        row=bytes([1,0])+struct.pack("<H",0xACED)+bytes(6)
        self.assertEqual(independent_candidates(row),[0xCED])

    def test_coordinate_quantization(self):
        self.assertEqual(coordinate(21.2498488),2124985)
        self.assertEqual(coordinate(-3.605805),-360581)
