import struct
from unittest import TestCase
from preflight import ordinal_crosswalk
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import parcel_bytes

REV=(b"fixture RD",b"fixture IOF")

def graph(edges):
    return parcel_bytes([(0,0),(1,0),(2,0),(3,0)], [],
                        [((False,a),(False,b)) for a,b in edges])

def pair(a,b,**overrides):
    kw=dict(old_ids=("legal-id-A","legal-id-B"),new_ids=("legal-id-B","legal-id-A"),old_revision=REV,new_revision=REV)
    kw.update(overrides)
    return ordinal_crosswalk(a,b,**kw)

class TestCrosswalk(TestCase):
    def test_permute_independent_directed_edges(self):
        self.assertEqual(pair(graph([(0,1),(2,3)]),graph([(2,3),(0,1)])),{0:1,1:0})

    def test_negative_direction_identity_revision(self):
        a=graph([(0,1),(2,3)])
        for b,kw in ((graph([(3,2),(0,1)]),{}),(graph([(2,3),(0,1)]),dict(new_ids=("legal-id-A",)*2)),(graph([(2,3),(0,1)]),dict(new_revision=(b"changed",REV[1])))):
            with self.subTest(kw=kw), self.assertRaises(ValueError): pair(a,b,**kw)

    def test_stale_s4_is_invalid(self):
        a=graph([(0,1),(2,3)])
        b=bytearray(a)
        offset=struct.unpack_from("<H",b,20)[0]
        b[offset:offset+28]=a[offset+14:offset+28]+a[offset:offset+14]
        with self.assertRaisesRegex(ValueError,"incidence"):
            pair(a,b)
