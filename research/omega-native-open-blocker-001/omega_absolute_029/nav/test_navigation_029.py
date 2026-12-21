"""Directed malformed authored-row, graph and grid controls. Not OEM tests."""
import argparse, sys, unittest
from pathlib import Path
from multiscale_029 import SH,records,setup
from scale_readback_029 import split
from topology_029 import audit
class Layer:
    def __init__(self,body,n=1):self.body=body;self.layers=[(),(),(),[(0,len(body),len(body),n)]]
    def cell(self,layer,index):return self.body
def reading(body,sc=200000,g=None):
    ls=[None]*3+[g or (0,0,100,100,101,101,1,1,190,4,50000,100000,200000,500000)]
    return list(records(Layer(body),ls,3,sc))
class Controls(unittest.TestCase):
    def test_strict_physical_mask(self):
        raw=SH.pack(190,2,1025,2,1,2,4,0,1,2,3,4)
        self.assertEqual(reading(raw),[(0,(1,2,4,6),None)])
        for sc in (50000,100000,500000):self.assertEqual(reading(raw,sc),[])
        for i in (0,1,2,7,16,17,18):
            b=bytearray(raw);b[i]^=1
            with self.subTest(byte=i),self.assertRaises(ValueError):reading(bytes(b))
    def test_cell_extent_not_silent(self):
        for body in (SH.pack(190,2,1025,2,90,2,4,0,90,2,15,0),SH.pack(190,2,1025,2,20,2,4,0,20,2,0,0),b''):
            with self.assertRaises(ValueError):reading(body)
    def test_rational_seam_and_exact_corner(self):
        g=(0,0,29,29,10,10,3,3)
        self.assertEqual(list(split(3,3,23,23,g)),[(0,3,3,10,10),(4,10,10,20,20),(8,20,20,23,23)])
        self.assertEqual(list(split(10,1,10,27,g)),[(1,10,1,10,10),(4,10,10,10,20),(7,10,20,10,27)])
    def test_undirected_multigraph(self):
        # Parallel collapsed A-B, isolated self-loop, and C-D critical even though C,D have the same E7 position.
        a=audit([('e1',1,2,0,0,1,1),('e2',1,2,0,0,1,1),('e3',2,3,1,1,600,600),('e4',3,4,600,600,600,600),('e5',5,5,0,1,0,1)])
        self.assertEqual((a['before'],a['after_all_short_hidden'],a['classes']['BRIDGE_IN_FULL_UNDIRECTED_SOURCE']),(2,4,1))
        self.assertEqual(a['classes']['ALTERNATE_PATH_REQUIRES_OTHER_E5_HOLD'],2)
        self.assertEqual(a['classes']['ALTERNATE_PATH_WITHOUT_ANY_E5_HOLD'],1)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('repo');a=p.parse_args();setup(a.repo);unittest.main(argv=[sys.argv[0],'-v'])
