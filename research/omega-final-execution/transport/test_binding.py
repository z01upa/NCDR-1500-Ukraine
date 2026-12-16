import unittest
from binding import apply,policy
class Test(unittest.TestCase):
    def setUp(self):
        self.src={1:([300,200],{'oneway':'yes'})}
        self.r=[1,0,None,300,200,[8,1],[9,1],300,1,[[8,0,True,[300]],[9,0,False,[200]]]]
    def test_flip(self):
        d=apply(self.r,self.src,set())
        self.assertEqual((d['physical_forward'],d['physical_backward']),(1,1))
    def test_same_position_distinct_id(self):
        self.r[3]=301
        with self.assertRaises(ValueError):apply(self.r,self.src,set())
    def test_duplicate_slot(self):
        with self.assertRaises(ValueError):apply(self.r,self.src,{(8,0)})
    def test_missing_copy(self):
        self.r[-1].pop()
        with self.assertRaises(ValueError):apply(self.r,self.src,set())
    def test_unknown(self):
        self.assertEqual(policy({}),('unknown','unresolved'))
        self.assertEqual(policy({'access':'yes','motor_vehicle:conditional':'no @ wet'}),('unknown','qualified'))
        self.assertEqual(policy({'oneway':'-1','access':'yes','motorcar':'no'}),('backward','explicit_no'))
