"""Exercise the existing structural linker; no navigation or physical admission."""
import unittest
from hashlib import sha256
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import parcel_bytes,link
from tools.NCDR224_INDEPENDENT_VERIFIER import read

XY=[(3622000,5001000),(3622001,5001000),(3622001,5001000),(3622002,5001000)]
E=[((False,0),(False,1)),((False,2),(False,3))]

class LocalCoincident(unittest.TestCase):
    def test_existing_default_preserves_rejection(self):
        with self.assertRaisesRegex(ValueError,'collision'):
            parcel_bytes(XY,[],E)
        with self.assertRaisesRegex(ValueError,'distinct'):
            link(dict(enumerate(XY)),[(0,1),(2,3)],{i:'p' for i in range(4)})

    def test_distinct_keys_and_components(self):
        raw=parcel_bytes(XY,[],E,lab_local_coincident=True)
        self.assertEqual(sha256(raw).hexdigest(),
            '7de77be04e6f73d554105a7060ef1056d7cfeba20f83921d20f1eea4109b0944')
        g=read(raw)
        self.assertEqual(g['coordinates'],XY)
        self.assertEqual(g['nodes'][1]['refs'],[0])
        self.assertEqual(g['nodes'][2]['refs'],[1])
        self.assertEqual([e['ends'] for e in g['edges']],[list(e) for e in E])

    def test_fail_closed_when_duplicate_touches_cut(self):
        for endpoint in (1,2):
            with self.assertRaisesRegex(ValueError,'interparcel'):
                parcel_bytes(XY,[(3622004,5001000)],E+[((False,endpoint),(True,0))],
                             lab_local_coincident=True)

    def test_unconfirmed_explicit_zero_length(self):
        with self.assertRaisesRegex(ValueError,'coincident segment length'):
            parcel_bytes(XY,[],E+[((False,1),(False,2))],lab_local_coincident=True)

    def test_invalid_or_aliased_external_ordinal(self):
        with self.assertRaisesRegex(ValueError,'external identity'):
            parcel_bytes(XY,[XY[1]],E,lab_local_coincident=True)
        with self.assertRaisesRegex(ValueError,'keyed endpoint'):
            parcel_bytes(XY,[],E+[((False,0),(False,-1))],lab_local_coincident=True)

    def test_ordinary_local_bytes_unchanged(self):
        ordinary=sorted(set(XY))
        e=[((False,0),(False,1)),((False,1),(False,2))]
        self.assertEqual(parcel_bytes(ordinary,[],e),parcel_bytes(ordinary,[],e,lab_local_coincident=True))

if __name__=='__main__':
    unittest.main()
