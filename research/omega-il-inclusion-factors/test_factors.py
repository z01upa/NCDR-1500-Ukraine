import unittest
from factors import classify

class Samples(unittest.TestCase):
    def test_two_arms(self):
        self.assertEqual(classify({0:1},{1:1}),('separate',0,(1,1)))
    def test_alias_or_only_one_distinct_arm(self):
        self.assertEqual(classify({0:1},{0:1,1:0}),('aliased_or_one_shared',1,(0,1)))
    def test_shared_label_is_not_enough_to_reject(self):
        self.assertEqual(classify({0:1,1:0},{0:1,2:0}),('separate',1,(1,1)))
