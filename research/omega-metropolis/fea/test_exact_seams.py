"""Mathematical seam test only. Does not define OEM FEA ownership or rendering."""
from fractions import Fraction as F
import unittest

def split(a,b,seams):
    """Preserve directed extent, fail closed on unrepresentable intersections."""
    if a==b:raise ValueError('degenerate segment')
    cuts={F(0),F(1)}
    for axis,position in seams:
        diff=b[axis]-a[axis]
        if not diff:
            if a[axis]==position:raise ValueError('line coincides with seam; ownership unproven')
            continue
        t=F(position-a[axis],diff)
        if 0<t<1:cuts.add(t)
    cuts=sorted(cuts)
    points=[tuple(x+t*(y-x) for x,y in zip(a,b)) for t in cuts]
    if any(x.denominator!=1 for p in points for x in p):raise ValueError('fractional seam')
    points=[tuple(map(int,p)) for p in points]
    return list(zip(points,points[1:])),list(zip(cuts,cuts[1:]))

class SeamControls(unittest.TestCase):
    def test_order_and_unique_coverage(self):
        a,b=(0,0),(12,6)
        seams=[(0,8),(0,4),(1,2),(0,0),(0,12),(0,8)]
        parts, intervals=split(a,b,seams)
        self.assertEqual(parts,[((0,0),(4,2)),((4,2),(8,4)),((8,4),(12,6))])
        self.assertEqual(intervals,[(0,F(1,3)),(F(1,3),F(2,3)),(F(2,3),1)])
        self.assertEqual(sum(hi-lo for lo,hi in intervals),1)
        for t in [F(0),F(1,7),F(1,3),F(1,2),F(2,3),F(6,7),F(1)]:
            self.assertEqual(sum(lo<=t<hi or hi==t==1 for lo,hi in intervals),1)
        self.assertEqual(split(b,a,seams)[0],[(q,p) for p,q in parts[::-1]])
    def test_fractional_rejected(self):
        with self.assertRaisesRegex(ValueError,'fractional seam'):split((0,0),(3,2),[(0,1)])
    def test_coincident_seam_unresolved(self):
        with self.assertRaisesRegex(ValueError,'ownership unproven'):split((1,0),(1,3),[(0,1)])

if __name__=='__main__':unittest.main()
