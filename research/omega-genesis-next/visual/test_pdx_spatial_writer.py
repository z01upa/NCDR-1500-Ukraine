from unittest import TestCase
from pdx_spatial_writer import spatial
from pdx_inspect import Poi, INDEX, row

def pt(x,y):
    return Poi(b'A',b'',0,3,b'C',b'',x,y,1,2,3)

class Spatial(TestCase):
    bounds=(-10,-8,10,8)
    def test_grid(self):
        a,b,c,d=pt(-10,-8),pt(-1,-1),pt(0,0),pt(10,8)
        source=[d,c,b,a,b]
        params=[(10,8,3,source,range(len(source))),(10,8,3,[],[]),(10,8,3,[a,b],[0])]
        idx,body,spans=spatial(self.bounds,params)
        self.assertEqual((idx,body,spans),spatial(self.bounds,params))
        self.assertEqual(spans,[(3,0),(0,36),(1,36)])
        offsets=list(INDEX.iter_unpack(idx))
        self.assertEqual([t[:2] for t in offsets],[(0,3),(4,1),(8,1),(0,1)])
        p=0
        for (_,num,offset),records in zip(offsets,([b,a,b],[c],[d],[a])):
            self.assertEqual(p,offset)
            for r in records:
                read,p=row(body,p,len(body));self.assertEqual(r,read)
        self.assertEqual(len(body),p)
    def test_bad_pitch(self):
        for step in [0,-1,True,0.5]:
            with self.assertRaises(ValueError):spatial(self.bounds,[(step,1,3,[],[])])
    def test_bounds(self):
        for x,y in [(11,0),(-11,0),(0,-9),(0,9)]:
            with self.assertRaises(ValueError):spatial(self.bounds,[(10,8,3,[pt(x,y)],[0])])
    def test_overflow(self):
        with self.assertRaises(ValueError):spatial((0,0,100000,100000),[(1,1,100001,[pt(100000,0)],[0])])
    def test_selector(self):
        for sel in [[0,0],[-1],[1],[False]]:
            with self.assertRaises(ValueError):spatial(self.bounds,[(1,1,100001,[pt(1,1)],sel)])
