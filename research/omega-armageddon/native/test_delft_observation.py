from unittest import TestCase
from delft_observation import compare
from test_station import draft,scan,page
from station import DIRECTIONS


def setup(forward=('BAGIJN HOF','OTHER'),reverse=('OUDE DELFT','B')):
    data=draft()
    for i,s in enumerate(data['sessions']):
        for j,k in enumerate(DIRECTIONS):
            owner=k.split(' → ')[0]
            labels=forward if j==0 else reverse
            s['intersections'][k]=scan(page(3+2*i+j,0,list(labels)),
                reviewed_context=dict(city='Delft',owner=owner,menu='Intersection'))
    return data


class Delft(TestCase):
    def test_both_directions_no_implicit_inference(self):
        r=compare(setup(),('BAGIJNHOF','OTHER'))
        f,b=(r['directions'][d] for d in DIRECTIONS)
        self.assertEqual(f['stored_comparison'],'MATCHED_STORED_LABEL_ORDER')
        self.assertEqual(b['stored_comparison'],'NO_IMPLICIT_EXPECTED_LIST')
        self.assertTrue(b['repeated_target_label_visible'])
        self.assertFalse(r['implicit_generation_verified'])
        self.assertFalse(r['physical_head_verified'])
        self.assertEqual(r['release'],'NO_GO')

    def test_reordered_or_different_list_not_exact(self):
        r=compare(setup(forward=('OTHER','BAGIJNHOF')),('BAGIJNHOF','OTHER'))
        self.assertEqual(r['directions'][DIRECTIONS[0]]['stored_comparison'],'MATCHED_STORED_MULTISET_DIFFERENT_ORDER')
        r=compare(setup(forward=('BAGIJNHOF',)),('BAGIJNHOF','OTHER'))
        self.assertEqual(r['directions'][DIRECTIONS[0]]['stored_comparison'],'DIFFERS_FROM_STORED_LABEL_MULTISET')

    def test_stale_incomplete_or_unclosed_reopen(self):
        for action in ('wrong_owner','partial','no_close','missing_context'):
            d=setup()
            p=d['sessions'][1]['intersections'][DIRECTIONS[1]]
            if action=='wrong_owner':
                p['reviewed_context']['owner']='OUDE DELFT'
            elif action=='partial':
                p['last_visible']=False
            elif action=='no_close':
                d['stock_close_observed']=False
            else:
                del p['reviewed_context']
            with self.subTest(action=action):
                r=compare(d,('BAGIJNHOF','OTHER'))['directions'][DIRECTIONS[1]]
                self.assertEqual(r['status'],'INCOMPLETE')
                self.assertIsNone(r['repeated_target_label_visible'])

    def test_implicit_order_drift(self):
        d=setup()
        d['sessions'][1]['intersections'][DIRECTIONS[1]]['pages'][0]['rows'].reverse()
        r=compare(d,('BAGIJNHOF','OTHER'))['directions'][DIRECTIONS[1]]
        self.assertEqual(r['status'],'UI_LIST_CHANGED')
        self.assertIsNone(r['repeated_target_label_visible'])
