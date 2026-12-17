import json
from unittest import TestCase
from route_evidence import review,digest


class RouteEvidence(TestCase):
    def sample(self, *, reverse=False, no_turn=False, stale=False):
        source=b'''<osm><way id="8"><nd ref="11"/><nd ref="12"/><nd ref="13"/>
          <tag k="motorcar" v="yes"/><tag k="oneway" v="yes"/></way></osm>'''
        mp=b'lab fixture'
        rows=[[8,0,11,12,True,[0,1],[0,2],[[0,3,[False,1],[False,2]]]],
              [8,1,12,13,False,[0,3],[0,2 if not stale else 9],[[0,4,[False,3],[False,2]]]]]
        canon=lambda x:json.dumps(x,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()
        summary=dict(schema='mp0-physical-crosswalk-v1',source_sha256=digest(source),mp0_sha256=digest(mp),
                     records_sha256=digest(canon(rows)),release='NO_GO',address_inference=False)
        ledger=canon(dict(summary=summary,records=rows))
        plan=canon(dict(schema='reviewed-lab-path-v1',
                        hops=[[0,3,True],[0,4,reverse]],turns=[] if no_turn else [[0,'confirmed_allowed','f'*64]]))
        return source,mp,ledger,plan,{k:digest(v) for k,v in zip(('source','mp0','ledger','plan'),(source,mp,ledger,plan))}

    def test_direction_not_inferred_from_storage(self):
        good=review(*self.sample())
        self.assertTrue(good['all_hops_explicit_and_turns_declared'])
        self.assertFalse(good['safe_routing_confirmed'])
        self.assertFalse(review(*self.sample(reverse=True))['all_hops_explicit_and_turns_declared'])

    def test_unreviewed_turn_and_shared_coordinate_not_enough(self):
        a=review(*self.sample(no_turn=True))
        self.assertEqual(a['counts']['unreviewed_transition'],1)
        self.assertFalse(a['all_hops_explicit_and_turns_declared'])
        b=review(*self.sample(stale=True))
        self.assertEqual(b['counts']['discontinuous_physical_key'],1)
        self.assertFalse(b['all_hops_explicit_and_turns_declared'])
