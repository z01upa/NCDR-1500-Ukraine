"""Independent controls: version, intersection qualification and occurrence identity."""
import hashlib
import unittest
from restore_roles import audit, relation_status

CLIP=b"""<osm>
<node id='2'/>
<way id='11'><nd ref='1'/><nd ref='2'/></way>
<way id='12'><nd ref='2'/><nd ref='3'/></way>
<relation id='42' version='5'>
  <member type='way' role='from' ref='11'/>
  <member type='way' role='to' ref='12'/>
  <tag k='type' v='restriction'/>
  <tag k='restriction' v='no_right_turn'/>
</relation></osm>"""
T={'type':'restriction','restriction':'no_right_turn'}
FROM=('way',11,'from')
VIA=('node',2,'via')
TO=('way',12,'to')
R=(5,T,(FROM,VIA,TO))
W={11:(1,2),12:(2,3)}


class RestoreRoles(unittest.TestCase):
    def evaluate(self, relations, ways=W, retained=((11,0,1,2),(12,0,2,3)), raw=CLIP):
        receipt={
            'drivable':False,'release':'NO_GO',
            'artifact':{'sha256':hashlib.sha256(b'MP0').hexdigest()},
            'source':{
                'source_sha256':hashlib.sha256(CLIP).hexdigest(),
                'retained_way_segment_node_ids':retained,
                'selected_segment_count':len(retained),
            },
        }
        return audit(raw, b'MP0', receipt, relations, ways)

    def test_only_exact_revision_and_order(self):
        a=(5,T,(FROM,TO))
        self.assertEqual(relation_status(a,R),'required_roles_restored')
        self.assertEqual(relation_status(a,(6,T,R[2])),'different_relation_version')
        self.assertEqual(relation_status(a,(5,{**T,'restriction':'no_left_turn'},R[2])),'different_relation_tags')
        self.assertEqual(relation_status(a,(5,T,(TO,VIA,FROM))),'not_ordered_member_subset')
        self.assertEqual(relation_status(a,a),'already_missing_roles_upstream')
        self.assertEqual(relation_status(a,None),'no_pinned_relation')
        self.assertEqual(relation_status((5,T,(FROM,FROM,TO)),R),'not_ordered_member_subset')

    def test_same_version_role_restoration_does_not_replace_candidate(self):
        result=self.evaluate({42:R})
        self.assertEqual(result['recovered_role_occurrences'],{'via':1})
        self.assertEqual(result['recovered_member_objects'],{'added_node_present_in_clipped_entities':1})
        self.assertEqual(result['topology_after_recovery'],{'one_retained_chain':1})
        self.assertFalse(result['native_serialized'])
        self.assertEqual(self.evaluate({42:R},retained=((11,0,1,2),))['topology_after_recovery'],
                         {'zero_retained_chains':1})
        self.assertEqual(self.evaluate({42:R},ways={**W,12:(3,2)})['topology_after_recovery'],
                         {'candidate_way_sequence_not_equal':1})
        with self.assertRaisesRegex(ValueError,'candidate revision'):
            self.evaluate({42:R},raw=CLIP+b' ')


if __name__=='__main__':
    unittest.main()
