import json
from struct import pack_into,unpack_from
from unittest import TestCase
from unittest.mock import patch
import greater_city_cty as m

def fixture(name,source_id,shift):
    points=[[shift,0],[shift+1,0],[shift,1],[shift,0]]
    return json.dumps(dict(type='FeatureCollection',features=[dict(type='Feature',
                      geometry=dict(type='Polygon',coordinates=[points]),
                      properties=dict(settlement_name=name,scope='settlement',source_id=source_id))])).encode()

class GreaterCTY(TestCase):
    def case(self):
        original=bytearray(272)
        original[:8]=b'SIEMENS\0'
        pack_into('<HII',original,84,3,1,272)
        original[128:135]=b'KHARKIV'
        polygons={'KHARKIV':fixture('Харків','fixture:1',0),'PISOCHYN':fixture('Пісочин','fixture:2',2)}
        plan={k:dict(scope='settlement',source_id=f'fixture:{i}',sha256=m.digest(v))
              for i,(k,v) in enumerate(polygons.items(),1)}
        return bytes(original),polygons,plan

    def test_separate_labels_without_native_claim(self):
        c,b,p=self.case()
        with patch.object(m,'BOUNDARY',m.digest(b['KHARKIV'])):
            out,proof=m.compile_labels(c,b,p)
        self.assertEqual(unpack_from('<HII',out,84),(3,2,450))
        self.assertEqual(out[94:272],c[94:])
        self.assertEqual(out[306:314],b'PISOCHYN')
        self.assertEqual(proof['release'],'NO_GO')

    def test_reject_hromada_wrong_pin_duplicate_and_wrong_identity(self):
        c,b,p=self.case()
        with patch.object(m,'BOUNDARY',m.digest(b['KHARKIV'])):
            for changed in ({'scope':'hromada'},{'sha256':'0'*64},{'source_id':'fixture:1'}):
                with self.assertRaises(ValueError):
                    m.compile_labels(c,b,dict(p,PISOCHYN=dict(p['PISOCHYN'],**changed)))
            with self.assertRaises(ValueError):
                m.compile_labels(c,dict(b,PISOCHYN=b['KHARKIV']),p)
            with self.assertRaises(ValueError):
                m.compile_labels(c,{'KHARKIV':b['KHARKIV']},p)
