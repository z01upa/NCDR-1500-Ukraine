import unittest
from same_way import classify

def slot(i,end):
    return ((0,8),i,i,end,True)

class Incidence(unittest.TestCase):
    def test_endpoint(self):
        self.assertEqual(classify([1,2],1,[slot(0,False)]),'complete_single_incidence')
    def test_both(self):
        self.assertEqual(classify([1,2,3],2,[slot(0,True),slot(1,False)]),'complete_multi_incidence')
    def test_partial(self):
        self.assertEqual(classify([1,2,3],2,[slot(0,True)]),'incomplete_incidence')
    def test_loop(self):
        self.assertEqual(classify([1,2,1],1,[slot(0,False),slot(1,True)]),'complete_multi_incidence')
    def test_degenerate(self):
        self.assertEqual(classify([1,1,2],1,[]),'degenerate')
    def test_wrong_orientation(self):
        with self.assertRaises(ValueError): classify([1,2],1,[slot(0,True)])
    def test_duplicate(self):
        with self.assertRaises(ValueError): classify([1,2],1,[slot(0,False)]*2)
