from hashlib import sha256
import json
import struct
from unittest import TestCase
from civil import build_civil


class Civil(TestCase):
    def test_named_points_bound_after_readback_and_wrong_poimember(self):
        src=b'''<osm><node id="1" lon="0.001" lat="0.01"><tag k="amenity" v="fuel"/><tag k="name" v="Fuel"/></node>
        <node id="2" lon="0.002" lat="0.012"><tag k="amenity" v="library"/><tag k="name:en" v="Library"/></node>
        <way id="3"><tag k="tourism" v="museum"/><tag k="name" v="Building"/></way>
        <node id="4" lon="0" lat="0.01"><tag k="amenity" v="parking"/><tag k="name" v="Boundary"/></node></osm>'''
        boundary=json.dumps(dict(features=[dict(geometry=dict(type='Polygon',
                       coordinates=[[[0,0],[0,1],[1,1],[1,0],[0,0]]]))])).encode()
        cty=bytearray(272)
        cty[:8]=b'SIEMENS\0'
        struct.pack_into('<HII',cty,84,3,1,len(cty))
        cty[128:131]=b'LAB'
        d=lambda x:sha256(x).hexdigest()
        options=dict(osm_pin=d(src),boundary_pin=d(boundary),cty_pin=d(cty),cty_candidate=d(cty),
                     city_claim=(0,d(cty[94:]),b'LAB'),secondary_policy='ALL_PRIMARY_LAB_CONTROL')
        raw,proof=build_civil(src,boundary,cty,**options)
        self.assertEqual((proof['primary_rows'],proof['secondary_rows']),(2,2))
        self.assertEqual(proof['counts']['non_point_geometry'],1)
        self.assertEqual(proof['counts']['on_boundary_not_inferred'],1)
        self.assertEqual(build_civil(src,boundary,cty,raw=raw,**options)[1],proof)
        with self.assertRaises(ValueError):
            build_civil(src,boundary,cty,**dict(options,secondary_policy='PERMITTED_FOR_SIEMENS'))
        with self.assertRaises(ValueError):
            build_civil(src,boundary,cty,**dict(options,cty_candidate='0'*64))
        with self.assertRaises((ValueError,struct.error)):
            build_civil(src,boundary,cty,raw=raw[:-1],**options)
