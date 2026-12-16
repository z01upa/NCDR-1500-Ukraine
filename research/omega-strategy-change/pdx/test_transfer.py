import unittest
from transfer import evaluate

class Test(unittest.TestCase):
    def test_matching(self):
        p={1:{1,2},2:{1,3}}
        t=evaluate([(8231,p,{1:{2},2:{1}}),(12,p,{1:{2},2:{3}}),(13,{1:{2,3}},{1:{2}})])
        self.assertEqual(t,dict(matched_locations=2,other_categories=2,same=1,different=1,nonminimum_same=1))
    def test_partial(self):
        p={1:{1,2}}
        for kept in [{},{1:{1,2}}]:
            self.assertEqual(evaluate([(8231,p,{1:{2}}),(22,p,kept)])['different'],1)
        with self.assertRaises(ValueError):
            evaluate([(8231,p,{1:{3}})])
