import unittest
from width import classify, Counter
class Width(unittest.TestCase):
    def match(self,h,k,d):
        c=Counter()
        classify([(0,1,h,1),(1,2,k,d)],c)
        return c
    def test_wide_negative(self):
        self.assertEqual(self.match(52,250,-200)['wide_gap2'],1)
    def test_narrow_positive(self):
        self.assertEqual(self.match(146,200,200)['narrow_gap2'],1)
    def test_agreement_excluded(self):
        self.assertFalse(self.match(50,60,-10))
    def test_wrong_orientation_excluded(self):
        c=Counter()
        classify([(1,1,52,1),(1,2,250,-200)],c)
        self.assertFalse(c)

