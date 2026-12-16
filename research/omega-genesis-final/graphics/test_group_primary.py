import unittest
from group_primary import group_primary
class Primary(unittest.TestCase):
    cities={27:['c'],5:['a'],11:['b','d']}
    def test_mode_one(self):
        self.assertEqual(group_primary(1,self.cities),{5:['a'],11:['b','d'],27:['c']})
    def test_explicit_disjoint_mode_two(self):
        self.assertEqual(group_primary(2,self.cities,[5,27]),{5:['a','b','d'],27:['c']})
    def test_reject_invalid_partition(self):
        for mode,starts in ((2,[]),(2,[11]),(2,[5,11,11]),(2,[5,25]),(1,[5,27]),(0,[])):
            with self.subTest(mode=mode,starts=starts),self.assertRaises(ValueError):
                group_primary(mode,self.cities,starts)
