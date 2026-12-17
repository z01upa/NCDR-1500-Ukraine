from continuity import join
import unittest
class Tests(unittest.TestCase):
    edges=[dict(ends=[(0,i),(0,i+1)]) for i in range(2)]
    def test_direct(self):
        for h,d,j in [(2,6,10),(10,-6,2)]:
            w=lambda a: (a<<16)|((d&255)<<8)|((d&768)>>2)|3
            r=join([(0,0,9,w(h)),(1,0,9,w(j))],self.edges)
            self.assertEqual((r['joins'],r['stored_gap2'],r['swapped_gap2']),(1,1,0))
    def test_different_key(self):
        a=(2<<16)|1539;b=(10<<16)|1539
        for row in [(1,0,10,b),(1,0,9,b^15),(1,0,9,b|16)]:
            self.assertFalse(join([(0,0,9,a),row],self.edges))
    def test_invalid(self):
        for row in [(2,0,9,2),(1,1,9,2)]:
            with self.assertRaises(ValueError):join([row],self.edges)
    def test_branch(self):
        row=(0,0,9,(2<<16)|1539)
        self.assertFalse(join([row,row,(1,0,9,(10<<16)|1539)],self.edges))
