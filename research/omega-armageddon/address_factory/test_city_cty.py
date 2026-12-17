from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch
from city_cty import build_city_cty


class CityCTY(TestCase):
    def case(self):
        s=b'<osm/>'
        b=json.dumps(dict(features=[dict(properties=dict(relation=3154746,version='82'),geometry=dict(type='Polygon'))])).encode()
        mp=b'(*$SIEMENS&^)NO_GO'
        r=json.dumps(dict(artifact=dict(sha256=sha256(mp).hexdigest()),source=dict(source_sha256=sha256(s).hexdigest()),
            profile='LAB_COINCIDENT_KEYS_GEOMETRY_ONLY',release='NO_GO',drivable=False,city_profile_947b=False)).encode()
        pins={k:sha256(v).hexdigest() for k,v in zip(('source','boundary','mp0','receipt'),(s,b,mp,r))}
        return (s,b,mp,r),pins

    def test_fresh_record_and_independent_layout(self):
        args,pins=self.case()
        with patch('city_cty.BOUNDARY',pins['boundary']):
            raw,p=build_city_cty(*args,pins=pins)
            self.assertEqual(p,build_city_cty(*args,pins=pins,raw=raw)[1])
            self.assertFalse(p['native_accepted'])
            self.assertEqual(p['label'],'KHARKIV')
            for loc in (0,38,86,127,130,271):
                changed=bytearray(raw);changed[loc]^=1
                with self.subTest(loc=loc),self.assertRaises(ValueError):
                    build_city_cty(*args,pins=pins,raw=changed)

    def test_rehash_cannot_move_graph(self):
        args,pins=self.case()
        changed=args[2]+b'stale'
        with patch('city_cty.BOUNDARY',pins['boundary']),self.assertRaisesRegex(ValueError,'graph revision'):
            build_city_cty(args[0],args[1],changed,args[3],pins=dict(pins,mp0=sha256(changed).hexdigest()))
