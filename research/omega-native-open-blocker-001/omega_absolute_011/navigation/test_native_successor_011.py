"""Independent scalar math controls, not live navigation or field semantics."""
import struct
import unittest

import native_successor_011 as s


class TestNumericalContracts(unittest.TestCase):
    def test_third_word_is_a_match_axis(self):
        got, scores = s.anchor_rank((12,-25,1), [(12,-25,0), (12,-25,1)],[(2,2),(63,2)])
        self.assertEqual((got,scores),(1,[(1,31)]))

    def test_two_signed_axes_and_low_half_word(self):
        self.assertEqual(s.typed(struct.pack("<iiI",-1234,2345,0xCAFE0002)),(-1234,2345,2))

    def test_minimum_is_after_division_and_ties_keep_first_slot(self):
        self.assertEqual(s.anchor_rank((0,0,0), [(0,0,0)]*3,[(28,3),(19,2),(11,3)]),
                         (2,[(0,9),(1,9),(2,3)]))
        self.assertEqual(s.anchor_rank((0,0,0), [(0,0,0)]*2,[(28,3),(19,2)])[0],0)

    def test_miss_not_nearest(self):
        self.assertEqual(s.anchor_rank((1,2,3), [(1,2,2), (1,3,3)],[(2,1),(4,1)]),(None,[]))

    def test_raw_base_speed_selection_for_class7(self):
        speeds=tuple(range(11,27))
        self.assertEqual(s.anchor_divisor(7<<3,speeds),speeds[7])
        self.assertEqual(s.anchor_divisor((7<<3)|1,speeds),speeds[3])

    def test_cost_class5_scales_before_rounding(self):
        d=(44,)*16
        b=(22,)*16
        self.assertEqual(s.predicted_cost((5<<3)|4,1000,d,b),(25,25,23))

    def test_class10_addition_is_after_narrowing(self):
        d=(44,)*10+(3,)+(44,)*5
        b=tuple(x//2 for x in d)
        self.assertEqual(s.predicted_cost(10<<3,231,d,b),(77,1077,77))
        self.assertEqual(s.predicted_cost(10<<3,1,d,b),(1,1001,1))

    def test_fail_scope_boundary(self):
        with self.assertRaises(ValueError):
            s.predicted_cost((5<<3)|7,19,(44,)*16,(22,)*16)
        with self.assertRaises(ValueError):
            s.predicted_cost(0,65536,(44,)*16,(22,)*16)


if __name__=="__main__":
    unittest.main()
