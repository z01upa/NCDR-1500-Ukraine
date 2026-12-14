import unittest
import xml.etree.ElementTree as ET
from tools.ncdr220_spatial_probe import quantize,contains
from tools.ncdr220_compiler_preflight import validate
from tools.ncdr220_waypoints import build, NS

class ChristmasChecks(unittest.TestCase):
    def test_quantize_negative_and_chosen_coordinates(self):
        self.assertEqual(quantize((36.2304,49.9935)),(3623040,4999350))
        self.assertEqual(quantize((-3.605805,55)),(-360581,5500000))
        with self.assertRaises(ValueError):quantize((200,60))
    def test_boundary_is_inclusive_and_exclusion_works(self):
        box=(-916181,3626352,3020566,7317051)
        self.assertTrue(contains(box,box[2:4]))
        self.assertFalse(contains(box,quantize((33.3926,47.9105))))
    def test_reference_file_contains_waypoints_not_turns_or_track(self):
        r=ET.fromstring(build([(36.2304,49.9935),(35.0462,48.4647),(33.3926,47.9105)]))
        self.assertEqual(len(r.findall(f"{{{NS}}}wpt")),3)
        self.assertFalse(r.findall(f"{{{NS}}}trk"))
    def test_preflight_fails_on_dangling_osm_edge(self):
        from ncdr_mac.graph import FORMAT
        r={"format":FORMAT,"nodes":[{"id":"a","lat":48,"lon":35}],
           "edges":[{"id":"e","a":"a","b":"missing","direction":"unknown","attributes":{}}]}
        with self.assertRaises(ValueError):validate(r)
