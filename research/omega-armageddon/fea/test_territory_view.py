from unittest import TestCase
from territory_view import omission_markers

class OmissionOverlay(TestCase):
    def fixture(self):
        nodes=''.join(f'<node id="{i}" lat="{50+i*1e-7}" lon="36"/>' for i in range(1,63))
        nd=''.join(f'<nd ref="{i}"/>' for i in range(1,63))
        return f'<osm>{nodes}<way id="91">{nd}</way></osm>'.encode()
    def test_reads_actual_markers_without_inventing_links(self):
        report={'source':{'excluded_segments':[[91,i,'zero_quantized_length'] for i in range(61)]}}
        markers=omission_markers(self.fixture(),report)
        self.assertEqual(len(markers),61)
        self.assertTrue(all(not point[2] for point in markers))
        self.assertAlmostEqual(markers[0][1],5000000.015)
        report['source']['excluded_segments'][0]=[91,61,'zero_quantized_length']
        with self.assertRaises(ValueError):
            omission_markers(self.fixture(),report)
