"""No implied permissions: scope omissions are not geometry omissions or turns."""
from hashlib import sha256
import unittest
from turn_dependencies import audit, missing_witnesses, tag_class

SOURCE=b"""<osm>
 <way id='1'><nd ref='10'/><nd ref='20'/><tag k='highway' v='residential'/></way>
 <way id='2'><nd ref='20'/><nd ref='30'/><tag k='highway' v='track'/></way>
 <relation id='10'>
   <member type='way' ref='1' role='from'/>
   <member type='node' ref='20' role='via'/>
   <member type='way' ref='2' role='to'/>
   <tag k='type' v='restriction'/><tag k='restriction' v='only_right_turn'/>
 </relation>
</osm>"""


class TurnDependencies(unittest.TestCase):
    def test_whole_way_exclusion_is_not_compiler_drop(self):
        def receipt(excluded, unsupported):
            return {'release':'NO_GO','drivable':False,
                   'artifact':{'sha256':sha256(b'mp').hexdigest()},
                   'source':{'source_sha256':sha256(SOURCE).hexdigest(),
                     'retained_way_segment_node_ids':((1,0,10,20),),'selected_segment_count':1,
                     'excluded_segments':excluded,'unsupported_or_nonroad_way_ids':unsupported}}
        r=audit(SOURCE,b'mp',receipt([], [2]))
        self.assertEqual(r['distinct_by_reason'],{'unsupported_or_nonroad_way:track':1})
        self.assertEqual(r['distinct_vehicle_tag_qualifications'],{'track:unresolved_access':1})
        self.assertEqual(r['required_member_roles_counted_per_relation'],{'to':1})
        self.assertEqual(r['blocked_tag_spelling'],{'simple_only_spelling':1})
        self.assertFalse(r['legal_maneuvers_confirmed'])
        self.assertFalse(r['native_serialized'])
        self.assertEqual(audit(SOURCE,b'mp',receipt([(2,0,'complex_node')],[]))['distinct_by_reason'],
                         {'complex_node':1})
        with self.assertRaisesRegex(ValueError,'conflicting occurrence'):
            audit(SOURCE,b'mp',receipt([(2,0,'complex_node')],[2]))
        with self.assertRaisesRegex(ValueError,'revision'):
            audit(SOURCE,b'not mp',receipt([], [2]))

    def test_alternative_chains_do_not_make_optional_occurrences_mandatory(self):
        a,b,c,d=(1,0),(2,0),(3,0),(4,0)
        sequences=frozenset({((20,), (a,b)),((20,), (a,b,c)),((20,), (a,d))})
        selected={a}
        options,reasons=missing_witnesses(sequences,selected,{b:'geometry',d:'scope'})
        self.assertEqual(options,{frozenset({b}),frozenset({d})})
        self.assertEqual(reasons,{b:'geometry',d:'scope'})
        with self.assertRaisesRegex(ValueError,'expected exclusively missing chains'):
            missing_witnesses(sequences,{a,b},{d:'scope'})

    def test_tag_exceptions_and_conditions_are_not_simple_turn_rules(self):
        base={'type':'restriction','restriction':'no_left_turn'}
        self.assertEqual(tag_class(base),'simple_no_spelling')
        self.assertEqual(tag_class({**base,'except':'motorcar'}),'qualified_or_special_form')
        self.assertEqual(tag_class({**base,'restriction:motorcar':'only_right_turn'}),'qualified_or_special_form')
        self.assertEqual(tag_class({**base,'restriction:conditional':'none @ (Su)'}),'qualified_or_special_form')


if __name__=='__main__':
    unittest.main()
