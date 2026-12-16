import unittest
from turn_link import index,link

class Test(unittest.TestCase):
    def setUp(self):
        self.rows=[[1,0,'',10,20,[1,1],[2,2],1000,4,[[1,7,True,[10]],[2,9,False,[20]]]],[2,0,'',20,30,[2,2],[2,3],1000,4,[[2,6,True,[20,30]]]]]
        self.members=[('from','way',1),('via','node',20),('to','way',2)]
        self.ways={1:([10,20],{}),2:([20,30],{})}
    def solve(self,**tags):
        return link(self.members,dict(restriction='no_left_turn',**tags),index(self.rows),self.ways)
    def test_reverse_copy(self):
        self.assertEqual(self.solve(),('bound',[((2,2),9,False),((2,2),6,True)]))
    def test_except(self):
        self.assertEqual(self.solve(**{'except':'bus'})[0],'qualified')
    def test_alias(self):
        self.rows[1][6]=[2,2]
        with self.assertRaises(ValueError):self.solve()
    def test_ambiguous(self):
        self.ways[2]=([9,20,30],{})
        self.assertEqual(self.solve()[0],'ambiguous_source')
    def test_missing(self):
        self.rows.pop()
        self.assertEqual(self.solve()[0],'missing_or_multiple_slots')
    def test_self(self):
        self.members[2]=('to','way',1)
        self.assertEqual(self.solve()[0],'same_way')
