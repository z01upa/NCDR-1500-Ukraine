from copy import deepcopy
from hashlib import sha256
import unittest
from revision_guard import compare

MP0=b"external fixture bytes (not a native MP0)"
H=sha256(MP0).hexdigest()
CENSUS=dict(file_sha256=H,logical_keyed_nodes=[[[0,0],[10,10]],[[0,2],[10,10]],[[0,3],[20,10]]],
            logical_keyed_edges=[[[0,0],[0,3]],[[0,2],[0,3]]])
def feature(u):
    return dict(geometry=dict(type='LineString',coordinates=[[10,10],[20,10]]),
                properties=dict(road_heads=[[0,u],[0,3]],masks=[1,None,None,None]))
PLAN=dict(mp0_sha256=H,features=[feature(0),feature(2)])

class Revision(unittest.TestCase):
    def test_distinct_heads_and_matching_revision(self):
        report=compare(PLAN,CENSUS,MP0)
        self.assertEqual((report['keyed_road_paths'],report['coincident_shape_repeats']),(2,1))

    def test_rejects_stale_mp0(self):
        with self.assertRaisesRegex(ValueError,'revision'):
            compare(PLAN,CENSUS,MP0+b'!')

    def test_rejects_xy_deduplication(self):
        for features in ([feature(0)],[feature(0),feature(0)]):
            with self.assertRaises(ValueError):
                compare(dict(PLAN,features=features),CENSUS,MP0)

    def test_wrong_location_or_missing_level_zero(self):
        f=deepcopy(PLAN)
        f['features'][0]['geometry']['coordinates'][0]=[11,10]
        with self.assertRaisesRegex(ValueError,'geometry'):
            compare(f,CENSUS,MP0)
        f=deepcopy(PLAN)
        f['features'][0]['properties']['masks'][0]=None
        with self.assertRaisesRegex(ValueError,'resolution'):
            compare(f,CENSUS,MP0)
