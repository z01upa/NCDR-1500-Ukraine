from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "factory"))
import unittest
import struct
from tools.NCDR224_NATIVE_PARCEL_WRITER import encode_s0_runs
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import parcel_bytes,container
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify

def parcel(xy, foreign, edges, *, coincident=False, long=False):
    return ((min(x for x,y in xy),min(y for x,y in xy),
             max(x for x,y in xy),max(y for x,y in xy)),
            parcel_bytes(xy,foreign,edges,lab_local_coincident=coincident,lab_long_s4=long))
A=[(10,10),(10,10),(20,10)]
A_EDGES=[((False,0),(False,2)),((False,1),(False,2))]

class CoincidentTest(unittest.TestCase):
    def test_same_coordinate_pair_retains_distinct_keyed_edges(self):
        p=parcel(A,[],A_EDGES,coincident=True)
        data,_=container({0:p})
        with self.assertRaises(ValueError):
            verify(data)
        v=verify(data,lab_coincident_s0=True)
        self.assertEqual(v['logical_keyed_edges'],[((0,0),(0,2)),((0,1),(0,2))])
        self.assertEqual(v['logical_keyed_nodes'],[((0,0),(10,10)),((0,1),(10,10)),((0,2),(20,10))])
        self.assertEqual(v['logical_edges'],[((10,10),(20,10))]*2)

    def test_reject_foreign_reference_to_coincident_group(self):
        p=parcel(A,[],A_EDGES,coincident=True)
        q=parcel([(30,10)],[(10,10)],[((False,0),(True,0))])
        data,_=container({0:p,1:q})
        with self.assertRaisesRegex(ValueError,'cross edge touches absent or ambiguous XY'):
            verify(data,lab_coincident_s0=True)

    def test_separate_same_parcel_head_group_can_coexist_with_safe_foreign(self):
        p=parcel(A,[(30,10)],A_EDGES+[((False,2),(True,0))],coincident=True)
        q=parcel([(30,10)],[(20,10)],[((True,0),(False,0))])
        data,_=container({0:p,1:q})
        v=verify(data,lab_coincident_s0=True)
        self.assertEqual(len(v['links']),1)
        self.assertEqual(v['logical_edge_count'],3)


    def test_long_continuation_is_not_a_coincident_head(self):
        xy=[(10,10),(10,10)]+[(20+i,10) for i in range(5)]
        edges=[((False,0),(False,i)) for i in range(2,7)]+[((False,1),(False,2))]
        # Reader-only mixed fixture: existing linker does not emit this combination.
        bbox,raw=parcel([(10,10),(11,10),*xy[2:]],[],edges,long=True)
        a,_,b=struct.unpack_from("<HHH",raw)
        s0=encode_s0_runs([[(10,10),*xy]])
        self.assertEqual(b-a,len(s0))
        data,_=container({0:(bbox,raw[:a]+s0+raw[b:])})
        v=verify(data,lab_coincident_s0=True,lab_long_s4=True)
        heads=dict(v['logical_keyed_nodes'])
        self.assertEqual([(0,0),(0,2)],[k for k,p in heads.items() if p==(10,10)])
        self.assertNotIn((0,1),heads)
        self.assertEqual(v['logical_edge_count'],6)
        self.assertIn(((0,2),(0,3)),v['logical_keyed_edges'])
