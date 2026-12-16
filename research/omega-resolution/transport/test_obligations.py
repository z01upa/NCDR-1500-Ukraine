import unittest
from collections import Counter
from lab_transport_obligations import relation_status,restriction

class CrosswalkTest(unittest.TestCase):
    def test_mentions_are_not_incidence(self):
        rel=[('from','way',1),('via','node',4),('to','way',2)]
        ways={1:None,2:None}
        a=Counter({(1,4):2,(2,4):1})
        self.assertEqual(relation_status(rel,ways,{4},a,a),'BOTH_WAYS_PRESENT_AT_VIA')
        self.assertEqual(relation_status(rel,ways,{4},a,Counter({(1,4):1,(2,4):1})),'PARTIAL_AT_VIA')
        self.assertEqual(relation_status(rel,ways,{4},Counter({(1,4):2}),a),'VIA_NOT_ON_ELIGIBLE_SOURCE_EDGE')
        self.assertEqual(relation_status(rel,ways,set(),a,a),'SOURCE_REFERENCE_MISSING')
    def test_unsupported_modes_not_silently_accepted(self):
        ways={1:None,2:None,3:None}
        a=Counter()
        self.assertEqual(relation_status([('from','way',1),('via','way',3),('to','way',2)],ways,set(),a,a),
                         'COMPLEX_MEMBER_SET_UNCHECKED')
        self.assertEqual(relation_status([('from','way',1),('to','way',2)],ways,set(),a,a),
                         'MEMBER_ROLES_UNSUPPORTED_OR_ABSENT')
        self.assertTrue(restriction({'restriction:motorcar:conditional':'no_left_turn @ (wet)'}))
        self.assertFalse(restriction({'type':'route','route':'bus'}))
