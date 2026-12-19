
import os
from pathlib import Path
from struct import pack,pack_into
import unittest

from pdx_road_reference_mf7 import (DESCRIPTOR,Graph,EdgeKey,s5helpers,hx,shape_digest,
                                   bounded_fragment,check_row,tail_key,raw_distance2,MF002,MF006)
from pdx_author_s5_fragment_mf7 import bind_occurrence
from pdx_native_metrics_mf7 import sphere_distance,planar_bearing

ROOT=Path(os.environ.get('MF007_TEST_REPO') or Path(__file__).resolve().parents[3])


def graph_fixture(delta=(7,36),token=0):
    # New inert S5 carrier; no source or road semantics claimed.
    ab=((3,4),(28,12))
    s0=b''.join(pack('<Hii',0,x,y) for x,y in ab)
    s4=pack('<BB4H',1,0,0,0,0,0)+pack('<BB4H',0x11,0,0,0,0,0)
    s5=pack('<HIHHI',0x8000,0xffff0000,0,1,9001)
    s10=pack('<2H2h',4,8,*delta)
    parts={0:(s0,2),4:(s4,2),5:(s5,1),10:(s10,1)}
    page=bytearray(46)
    for j in range(11):
        p,c=parts.get(j,(b'',0))
        pack_into('<2H',page,j*4,len(page),c);page.extend(p)
    pack_into('<H',page,44,len(s10))
    h=bytearray(114)
    h[:13]=b'(*$SIEMENS&^)'
    h[64]=token
    pack_into('<I',h,86,1);pack_into('<H',h,112,1)
    return bytes(h)+DESCRIPTOR.pack(0,0,50,50,138,len(page),len(page))+page


def claim(g,k=EdgeKey(0,0)):
    b,xy=g.checked_edge(k)
    return dict(graph_sha256=g.sha256,parcel=k.parcel,s5=k.edge,s5_wire_sha256=hx(b),shape_sha256=shape_digest(xy))


class Binding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parts=s5helpers(ROOT)

    def get(self,b=None):
        a=graph_fixture() if b is None else b
        return Graph(a,hx(a),self.parts)

    def test_big_endian_composite(self):
        e=EdgeKey(0x456,0xabc)
        self.assertEqual(e.wire,bytes.fromhex('00456abc'))
        self.assertEqual(EdgeKey.from_word(0x456abc),e)
        self.assertEqual(tail_key(b'\0'*20+e.wire+b'\0'*8),e.word)

    def test_impossible_key_cannot_alias_valid(self):
        for p,s in ((1,4096),(-1,0),(0,-1),(1,True),(65535,0)):
            with self.assertRaisesRegex(ValueError,'physical'):
                EdgeKey(p,s)
        with self.assertRaisesRegex(ValueError,'outside'):
            EdgeKey.from_word(0xffffffff)

    def test_bind_curved_edge_and_independent_slot(self):
        g=self.get()
        s=claim(g)
        self.assertEqual(g.checked_edge(EdgeKey(0,0))[1],((3,4),(10,40),(28,12)))
        self.assertEqual(bounded_fragment(g,s),b'\0'*4)
        self.assertTrue(check_row(g,b'\0'*32,s))
        with self.assertRaisesRegex(ValueError,'wire word'):
            check_row(g,b'\0'*20+pack('>I',1)+b'\0'*8,s)

    def test_no_digest_no_binding(self):
        b=graph_fixture()
        with self.assertRaisesRegex(ValueError,'physical SHA'):
            Graph(b,'0'*64,self.parts)
        g=self.get(b)
        with self.assertRaisesRegex(ValueError,'complete edge proof'):
            bounded_fragment(g,{'p':1})
        with self.assertRaisesRegex(ValueError,'unknown physical'):
            bounded_fragment(g,claim(g)|{'s5':1})

    def test_unchanged_body_different_revision_not_transferable(self):
        g=self.get()
        h=self.get(graph_fixture(token=1))
        self.assertEqual(g.page(0),h.page(0))
        with self.assertRaisesRegex(ValueError,'revision'):
            bounded_fragment(h,claim(g))

    def test_same_endpoints_and_same_s5_not_enough(self):
        g=self.get()
        h=self.get(graph_fixture(delta=(8,25)))
        k=EdgeKey(0,0)
        self.assertEqual(g.checked_edge(k)[0],h.checked_edge(k)[0])
        with self.assertRaisesRegex(ValueError,'ordered vertices'):
            bounded_fragment(h,claim(g)|{'graph_sha256':h.sha256})

    def test_exact_identity_not_two_endpoints(self):
        g=self.get()
        k=EdgeKey(0,0)
        rec=[111,4,12,18,True,0,0,[[0,0,[False,0],[False,1]]]]
        self.assertEqual(bind_occurrence(g,rec,(111,4,12,18),k,None)[0],k.wire)
        with self.assertRaisesRegex(ValueError,'source occurrence'):
            bind_occurrence(g,rec,(222,4,12,18),k,None)
        with self.assertRaisesRegex(ValueError,'endpoint binding'):
            bind_occurrence(g,rec[:7]+[[[0,0,[False,1],[False,0]]]],(111,4,12,18),k,0)

    def test_reciprocal_copies_must_never_be_guessed(self):
        g=self.get()
        rec=[111,4,12,18,True,0,0,[[0,0,[False,0],[False,1]],[1,0,[True,0],[False,1]]]]
        with self.assertRaisesRegex(ValueError,'reciprocal'):
            bind_occurrence(g,rec,tuple(rec[:4]),EdgeKey(0,0),None)
        with self.assertRaisesRegex(ValueError,'physical copy changed'):
            bind_occurrence(g,rec,tuple(rec[:4]),EdgeKey(0,0),1)

    def test_s10_distance_projection_uses_whole_ordered_path(self):
        pt=(10,40)
        chord=((3,4),(28,12))
        self.assertEqual(raw_distance2(pt,((3,4),pt,(28,12)))[0],0)
        self.assertGreater(raw_distance2(pt,chord)[0],0)

    def test_map_distances_not_bearing_units(self):
        self.assertEqual(sphere_distance((0,0),(100,0)),111)
        self.assertEqual(sphere_distance((0,6000000),(100,6000000)),55)
        self.assertEqual(planar_bearing((0,0),(0,0)),90)
        self.assertEqual(planar_bearing((0,0),(100,-71)),325)
        self.assertEqual(planar_bearing((0,0),(100,71)),35)
        self.assertEqual(planar_bearing((0,6000000),(100,6000100)),45)


if __name__=='__main__':
    unittest.main()

