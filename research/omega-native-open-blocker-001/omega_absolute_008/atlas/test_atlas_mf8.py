"""Independent receipt and geometry controls; no OEM assets distributed."""
import json
from pathlib import Path
import unittest
from struct import pack

from stock_polygon_mf8 import BOX, HEIGHT, INNER, PITCH, RECT, TRI, WIDTH, oracle, ppm_from_plane
from stock_fea_polygon_mf8 import SPECS, View
from stock_author_viewport_mf8 import FEA, MP0

DATA=Path(__file__).resolve().parent

def receipt(name):
    return json.loads((DATA/name).read_bytes())

class AtlasLab(unittest.TestCase):
    def test_rectangle_exact_exclusive_right_and_bottom(self):
        self.assertEqual(oracle((RECT,),BOX),{(x,y) for y in range(2,12) for x in range(4,20)})
    def test_nested_same_orientation_fills(self):
        self.assertEqual(oracle((RECT,INNER),BOX),oracle((RECT,),BOX))
    def test_nested_opposite_orientation_hole(self):
        self.assertEqual(len(oracle((RECT,INNER[::-1]),BOX)),105)
    def test_disjoint_and_empty(self):
        for clip in ((32,24,41,30),(0,0,0,0)):
            self.assertFalse(oracle((TRI,),clip))
    def test_ungrounded_view_refuses_non_quarter_angle(self):
        with self.assertRaisesRegex(ValueError,'unreviewed viewport'):
            View(TRI,quarters=4)
    def test_raw_rgb565_capture_strips_padding_without_drawing(self):
        data=(pack('<HH',0xf800,0x07e0)+bytes(PITCH-4))*HEIGHT
        header,rgba=ppm_from_plane(data).split(b'\n255\n',1)
        self.assertEqual(header,f'P6\n{WIDTH} {HEIGHT}'.encode())
        self.assertEqual(len(rgba),WIDTH*HEIGHT*3)
        self.assertEqual(rgba[:9],bytes((255,0,0,0,255,0,0,0,0)))
    def test_receipt_preserves_guarded_native_span_counts(self):
        r=receipt('DDI-SPANS-008.json')
        self.assertFalse(r['stock_api_surface'])
        self.assertEqual(sum(x['changes'] for x in r['cases'].values()),731)
        self.assertEqual(sum(x['used_ddi_fill'] for x in r['cases'].values()),7)
        self.assertEqual(r['arithmetic_imports']['_modls']['ordinal'],2005)
    def test_original_receipt_binds_six_pinned_flags_and_planes(self):
        r=receipt('BNL-FEA-RGB565-008.json')
        rows=r['cases']
        self.assertEqual(set(rows),{s[-1] for s in SPECS})
        self.assertEqual(r['actual_software_ddi_pixels'],977)
        self.assertTrue(all(x['dispatch']['dispatch_mode']==1 and x['local_flags_only_negative']['dispatch_mode']==0
                            for x in rows.values()))
        self.assertFalse(r['stock_atlas_live_surface'])
    def test_original_cell_lineage(self):
        r=receipt('BNL-FEA-RGB565-008.json')
        cells=r['original_cells']
        self.assertEqual(len(cells),5)
        self.assertEqual(sum('output_sha256' in c for c in cells.values()),3)
        self.assertTrue(all(x['logical_cell_sha256']==cells[str(x['cell'])]['logical_sha256']
                            for x in r['cases'].values()))
    def test_authored_q2_fragment_receipt_not_a_frame(self):
        r=receipt('HELD-FEA-VIEWPORT-Q2-008.json')
        self.assertEqual((r['held_fea_sha256'],r['held_mp0_sha256']),(FEA,MP0))
        self.assertEqual(r['mode_case_count'],18)
        self.assertFalse(r['backend_pixels_observed'])
        for p in r['profiles'].values():
            self.assertEqual(len(p['modes']),6)
            for v in p['modes'].values():
                self.assertEqual(len(v['stock_q2_command_fragments']),2)
                self.assertEqual(v['flattened_control']['lost_native_stroke_terminators'],1)
                self.assertTrue(all(q['frame_prefix']['prefix_value']==q['bytes_written']+4
                                    for q in v['stock_q2_command_fragments']))

if __name__=='__main__':
    unittest.main(verbosity=2)
