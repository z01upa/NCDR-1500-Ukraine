import unittest
from pdx_inspect import Poi,row,INDEX
from pdx_buckets import build
def point(c):
    return Poi(b'X',b'Y',4,c,b'T',b'',1,-1,0,2,3)

class Check(unittest.TestCase):
    def test_two_modes(self):
        rows=[point(k) for k in (9,4,12)]
        args=[(2,rows,[2,1]),(1,[point(8)],[1])]
        idx,data,cat=build(args)
        self.assertEqual(build(args),(idx,data,cat))
        self.assertEqual(cat,[(2,0),(1,24)])
        i=0
        for key,num,pos in INDEX.iter_unpack(idx):
            self.assertEqual(pos,i);decoded=[]
            for _ in range(num):
                r,i=row(data,i,len(data));decoded.append(r)
            self.assertEqual(key,min(r.city_key for r in decoded))
        self.assertEqual(i,len(data))
    def test_reject_split(self):
        with self.assertRaises(ValueError):build([(2,[point(7)]*2,[1,1])])
    def test_reject_mode_one_mix(self):
        with self.assertRaises(ValueError):build([(1,[point(2),point(3)],[2])])
    def test_reject_missing_row(self):
        with self.assertRaises(ValueError):build([(2,[point(4)],[2])])
    def test_reject_empty(self):
        with self.assertRaises(ValueError):build([(2,[],[0])])
