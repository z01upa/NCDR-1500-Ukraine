import unittest
from role_chain import transitions

class Chains(unittest.TestCase):
    def test_ambiguous_via_way_and_dropped_edge(self):
        w={1:[10,11,12],2:[11,20,21],3:[21,31]}
        r=[('way',1,'from'),('way',2,'via'),('way',3,'to')]
        self.assertEqual(transitions(r,w,{1:{0,1},2:{0,1},3:{0}}),('multiple_retained_chains',2,2))
        self.assertEqual(transitions(r,w,{1:{0,1},2:{0},3:{0}}),('zero_retained_chains',2,0))
        r[1]=('node',21,'via')
        self.assertEqual(transitions(r,w,{}),('no_source_role_chain',0,0))
    def test_missing_role_is_not_imputed(self):
        self.assertEqual(transitions([('way',1,'from'),('way',2,'to')],{1:[1,2],2:[2,3]},{}),
                         ('missing_role',0,0))
