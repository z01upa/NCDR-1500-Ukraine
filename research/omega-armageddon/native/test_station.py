import unittest
from pair import BNL_ISO, BNL_MP0
from station import DIRECTIONS, HOUSES, list_result, review


def page(n,start,rows):
    return {'frame_sha256':str(n)*64,'start':start,'rows':rows}


def scan(*pages,**changes):
    return {'clear_filter':True,'failure':False,'first_visible':True,'last_visible':True,
            'pages':list(pages),**changes}


def draft():
    control=scan(page(1,0,['A','B']),page(2,1,['B','BAGIJN HOF']))
    return {'image_sha256':BNL_ISO,'mp0_sha256':BNL_MP0,'environment':'NCDR1500',
            'unmodified':True,'stationary':True,'firmware_update':False,'stock_close_observed':True,
            'sessions':[{'phase':phase,'recording_sha256':str(n)*64,'stock_open_observed':True,
                         'houses':{HOUSES[1]:{'requested':'6','selected':'8','result':'accepted'}},
                         'intersections':{DIRECTIONS[0]:control}} for n,phase in ((1,'open'),(2,'reopen'))]}


class Station(unittest.TestCase):
    def test_directions_and_house_are_independent(self):
        x=review(draft())
        for s in x['sessions']:
            self.assertEqual(s['intersections'],{DIRECTIONS[0]:'PRESENT',DIRECTIONS[1]:'UNKNOWN'})
            self.assertEqual(s['houses'][HOUSES[1]],'SUBSTITUTED')
        self.assertEqual(x['aalbeke_position'],('UNRESOLVED',None))
        self.assertIn('NO_GO',x['native_claim'])

    def test_absence_requires_complete_list(self):
        self.assertEqual(list_result(scan(page(1,0,['A','B']),page(2,1,['B','C'])), 'D'),'ABSENT')
        for s in (scan(page(1,0,['A']),last_visible=False),scan(page(1,0,['A']),clear_filter=False),
                  scan(page(1,0,['A']),reported_total=2),scan(page(1,0,['A']),page(2,1,['B'])),
                  scan(page(1,0,['A','B']),page(2,1,['X','C'])),scan(page(1,0,[])),
                  scan(page(1,0,['A','B']),page(1,1,['B','C'])),
                  scan(page(1,0,['A']),empty_message_visible=True)):
            self.assertEqual(list_result(s,'D'),'UNKNOWN')
        self.assertEqual(list_result(scan(page(1,0,[]),empty_message_visible=True,reported_total=0),'D'),'ABSENT')

    def test_reopen_and_media(self):
        d=draft(); d['stock_close_observed']=False
        self.assertEqual(review(d)['sessions'][1]['intersections'][DIRECTIONS[0]],'UNKNOWN')
        d=draft(); d['mp0_sha256']='0'*64
        with self.assertRaises(ValueError):
            review(d)
        d=draft(); d['sessions'][1]['recording_sha256']=d['sessions'][0]['recording_sha256']
        with self.assertRaises(ValueError):
            review(d)

    def test_fresh_oude_delft_has_separate_numberless_stages(self):
        d=draft()
        d['sessions'][0]['numberless_street']=dict(
            city='DELFT',street='OUDE DELFT',fresh_address_input=True,number_was_blank=True,
            digits_entered=False,read_error=False,route_started=False,listed=True,street_selected=True)
        d['sessions'][0]['houses']['DELFT/OUDE DELFT/125']=dict(
            requested='125',selected='125',result='accepted')
        r=review(d)
        result=r['sessions'][0]['numberless_street']
        self.assertEqual(result,dict(listed='OBSERVED',street_selected='OBSERVED',
                                     map_preview='UNKNOWN',destination_offered='UNKNOWN'))
        self.assertEqual(r['sessions'][0]['houses']['DELFT/OUDE DELFT/125'],'EXACT')
        self.assertIn('NO_GO',r['native_claim'])

    def test_numberless_read_error_or_prefill_never_yields_positive(self):
        d=draft()
        fields=dict(city='DELFT',street='OUDE DELFT',fresh_address_input=True,number_was_blank=True,
                    digits_entered=False,read_error=False,route_started=False,listed=True)
        for bad in (dict(number_was_blank=False),dict(read_error=True),dict(digits_entered=True),
                    dict(fresh_address_input=False),dict(route_started=True),
                    dict(listed=False,street_selected=True),dict(street_selected=1)):
            with self.subTest(bad=bad):
                d['sessions'][0]['numberless_street']=dict(fields,**bad)
                r=review(d)['sessions'][0]['numberless_street']
                self.assertEqual(set(r.values()),{'UNKNOWN'})
        d['sessions'][0]['numberless_street']=fields
        d['sessions'][0]['cd_read_error']=True
        self.assertEqual(set(review(d)['sessions'][0]['numberless_street'].values()),{'UNKNOWN'})
