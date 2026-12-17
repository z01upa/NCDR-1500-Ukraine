import unittest
from membership import candidates

class Eligibility(unittest.TestCase):
    def test_require_both_explicit_and_same_head(self):
        self.assertEqual(list(candidates({0:{1,2,3},1:{4,5}}, {1,2,4})),[(1,2)])
    def test_dense_head_ignored_by_declared_scope(self):
        self.assertEqual(list(candidates({0:{1,2,3}}, {1,2,3},limit=2)),[])
