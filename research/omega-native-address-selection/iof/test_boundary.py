from collections import Counter
from unittest import TestCase
from boundary import links_at_boundary,classify

class BoundaryTest(TestCase):
    def test_exact_reciprocal_duplicates_vs_missing(self):
        x,y=(0,0),(1,1)
        one,two=1,4098
        pair={ (x,y): ([(one,{7,8},10)],[(two,{7,9},10)]) }
        extra=links_at_boundary(pair,{x:one,y:two},Counter())
        self.assertEqual(extra,{one:{7,9},two:{7,8}})
        rows=[(7,8,one),(7,9,one),(7,9,two),(7,9,two-1),(9,8,5),(7,9,one-1)]
        c=classify(rows,{one:{7,8},two:{7,9}},extra)
        self.assertEqual(c['both_local_boundary_duplicate'],2)
        self.assertEqual(c['both_recovered_one'],1)
        self.assertEqual(c['neither_combined'],3)
        self.assertEqual(c['shifted_combined_both'],2)
    def test_reject_wrong_length_parallel_and_collisions(self):
        x,y=(0,0),(1,1)
        a,b=(1,{7},10),(4098,{9},10)
        c=Counter()
        for pair,points in [
            (([a],[(4098,{9},11)]),{x:1,y:4098}),
            (([a,a],[b]),{x:1,y:4098}),
            (([a],[b]),{x:None,y:4098}),
            (([a],[]),{x:1,y:4098}),
        ]: self.assertFalse(links_at_boundary({(x,y):pair},points,c))
        self.assertEqual(c['excluded_boundary_groups'],4)
    def test_recover_two_or_one_without_activating_unwitnessed(self):
        c=classify([(7,8,5),(7,8,7),(7,9,8)],{7:{8}},{5:{7,8},7:{7},8:{7}})
        self.assertEqual(c['both_recovered_two'],1)
        self.assertEqual(c['both_recovered_one'],1)
        self.assertEqual(c['only_one_combined'],1)
    def test_swap_is_an_involution_not_an_identity(self):
        from boundary import swap_selectors
        for lo in range(16):
            w=0x1234a0|lo
            expected=0x1234a0|((lo&3)<<2)|(lo>>2)
            self.assertEqual(swap_selectors(w),expected)
            self.assertEqual(swap_selectors(expected),w)
