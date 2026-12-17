from hashlib import sha256
from unittest import TestCase
from audit import audit

XML=b"""<osm><node id='1' lat='1' lon='2'/><node id='2' lat='1' lon='3'/><node id='3' lat='1' lon='4'/><way id='5'><nd ref='1'/><nd ref='2'/><nd ref='3'/><tag k='oneway' v='-1'/></way><relation id='7'><member type='way' ref='5'/><tag k='type' v='restriction'/></relation></osm>"""
BASE=dict(source_sha256=sha256(XML).hexdigest(),selected_segment_count=1,
          retained_way_segment_node_ids=[[5,0,2,1]],excluded_segments=[[5,1,'zero_quantized_length']])

class Audit(TestCase):
    def test_keeps_reverse_source_edge_and_incomplete_restriction(self):
        r=audit(XML,BASE,lambda a,b:500)
        self.assertEqual(r['metric_mm']['minimum'],500)
        self.assertEqual(r['restrictions']['not_all_members_retained'],1)
        self.assertEqual(r['direction']['-1'],1)
        self.assertEqual(r['access']['unknown'],1)
        self.assertFalse(r['native_serialized'])
    def test_rejects_source_or_identity_mismatch(self):
        for d in (dict(BASE,source_sha256='0'*64),dict(BASE,retained_way_segment_node_ids=[[5,0,1,3]]),
                  dict(BASE,retained_way_segment_node_ids=[[5,0,1,2],[5,0,2,1]])):
            with self.subTest(d=d),self.assertRaises(ValueError): audit(XML,d,lambda a,b:1)
