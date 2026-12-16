"""Small exact-identity and distance controls; no native/optical claim."""
import unittest
from lab_metric import source_lengths, sha

XML=b"""<osm><node id="1" lon="36.0" lat="50.0"/><node id="2" lon="36.00001" lat="50.0"/><node id="3" lon="36.1" lat="50.1"/>
<way id="44"><nd ref="1"/><nd ref="2"/><nd ref="3"/></way></osm>"""

def report(raw=XML, rows=None):
    return dict(source_sha256=sha(raw), retained_way_segment_node_ids=rows or [[44,0,1,2]])

class MetricSourceTests(unittest.TestCase):
    def test_unrounded_source_and_nearest_mm(self):
        lengths=source_lengths(XML,report(),lambda a,b: 0.7502)
        self.assertEqual(lengths,{((3600000,5000000),(3600001,5000000)):750})
    def test_bad_pins_and_ordinals(self):
        with self.assertRaisesRegex(ValueError,"digest"):
            source_lengths(XML+b' ',report(),lambda *_:1.0)
        with self.assertRaisesRegex(ValueError,"provenance"):
            source_lengths(XML,report(rows=[[44,1,1,2]]),lambda *_:1.0)
        with self.assertRaisesRegex(ValueError,"duplicate"):
            source_lengths(XML,report(rows=[[44,0,1,2],[44,0,1,2]]),lambda *_:1.0)
    def test_missing_dependency_and_equal_xy_fail(self):
        missing=XML.replace(b'<node id="2" lon="36.00001" lat="50.0"/>',b'')
        with self.assertRaisesRegex(ValueError,"incomplete"):
            source_lengths(missing,report(missing),lambda *_:1.0)
        same=XML.replace(b'36.00001',b'36.0')
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            source_lengths(same,report(same),lambda *_:1.0)

if __name__=="__main__":
    unittest.main()
