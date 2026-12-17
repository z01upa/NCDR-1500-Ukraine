import json
from unittest import TestCase
from unittest.mock import patch
from zone_lifecycle import verify,sha,BNL_ISO,BNL_MP0


ZONE=b'pure synthetic zone, not navigation settings'


def fixture(bad=None):
    raw=b''
    events=[]
    for phase in ('cold','reopen'):
        for event,value in (
            ('open',dict(open_mode=phase)),('read',dict(resource='MP0',bytes_read=8,mp0_sha256=BNL_MP0)),
            ('register',dict(identity='fixture-db')),
            ('version',dict(identity='fixture-db',value='fixture DBVersion',source='registered_provider',provider_status=0)),
            ('address',dict(identity='fixture-db',source='stock_menu',match='Delft')),
            ('close',{})):
            row=dict(event=event,session=phase,provider='fixture-provider',success=True,**value)
            if bad=='boolean_status' and event=='version':
                row['provider_status']=False
            if bad=='different_provider' and event=='register':
                row['provider']='other'
            events.append(dict(row,offset=len(raw)))
            if event=='address':
                row.update(event='menu_drawn',selection=row.pop('match'))
            if event=='read' and bad!='no_zone':
                row['zone_read']=dict(sha256=sha(ZONE),bytes=len(ZONE) if bad!='boolean_size' else True,
                                      source='matched_medium')
            raw+=json.dumps(row).encode()+b'\n'
    review=dict(schema='stock-lifecycle-evidence-v1',setup_sha256='c'*64,media={})
    d=dict(role='original',environment='NCDR1500',stationary=True,unmodified=True,firmware_update=False,
           setup_sha256=review['setup_sha256'],expected_address='Delft',image_sha256=BNL_ISO,
           mp0_sha256=BNL_MP0,recording_sha256=sha(raw),events=events)
    receipt=json.dumps(d).encode()
    review['media']['original']={k:d[k] for k in ('image_sha256','mp0_sha256','recording_sha256','expected_address')}
    review['media']['original'].update(zone_sha256=sha(ZONE),receipt_sha256=sha(receipt))
    r=json.dumps(review).encode()
    return {'original':(receipt,raw,ZONE)},r,sha(r)


class ZoneLifecycle(TestCase):
    def test_structural_file_binding_only(self):
        with patch('zone_lifecycle.BNL_ZONE',sha(ZONE)):
            r=verify(*fixture())
            self.assertEqual(r['media'][0]['zone_reads_bound'],2)
            self.assertFalse(r['native_accepted'])

    def test_missing_or_bad_capture_even_when_rehashed(self):
        with patch('zone_lifecycle.BNL_ZONE',sha(ZONE)):
            for bad in ('boolean_status','different_provider','no_zone','boolean_size'):
                with self.subTest(bad=bad),self.assertRaises(ValueError):
                    verify(*fixture(bad))
            p,r,h=fixture()
            with self.assertRaises(ValueError):
                verify(p,r,'0'*64)
            d,raw,_=p['original']
            with self.assertRaises(ValueError):
                verify({'original':(d,raw,b'replaced')},r,h)
