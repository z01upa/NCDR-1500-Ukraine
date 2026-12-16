import unittest
from oracle import audit
class Cases(unittest.TestCase):
    def test_side_over_packed_word(self):
        a=(0,0,0,(100<<16)|0x020c)
        b=(0,0,0,(100<<16)|0x0103)
        c=audit([a,b])
        self.assertEqual(c['packed_word_would_reverse'],1)
        self.assertEqual(c['pair_inversions'],0)
        self.assertEqual(audit([b,a])['pair_inversions'],1)
    def test_different_rd_not_paired(self):
        self.assertFalse(audit([(0,0,1,12),(0,0,2,3)]))

