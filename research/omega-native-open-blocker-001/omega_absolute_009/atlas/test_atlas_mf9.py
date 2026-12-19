"""Fast controls on executed receipt invariants, source identities and PNG bytes."""
import json
from pathlib import Path
import struct
import unittest
import zlib
from stock_offscreen_line_mf9 import H, PITCH, W, acceptable_pixel, background, params_pixels, rectangle_ok
from stock_shared_plane_mf9 import FEA, MP0, rgb565_png

HERE=Path(__file__).resolve().parent

def proof(n):
    return json.loads((HERE/n).read_bytes())

class Atlas009(unittest.TestCase):
    def test_exact_driver_callback_and_table_counts(self):
        r=proof("GRAPHICS-INIT-009.json")
        self.assertEqual(r['actual_gwes_ddi']['returned_status'],1)
        self.assertEqual(r['actual_gwes_ddi']['abi_bytes'],108)
        self.assertEqual(len(r['actual_gwes_ddi']['actual_callback_targets']),13)
        self.assertEqual(r['actual_gwes_ddi']['returned_executable_slots'],24)
        self.assertEqual(r['actual_gwes_ddi']['unused_slots'],3)
        self.assertFalse(r['native_surface'])

    def test_driver_negatives_and_different_system_boundaries(self):
        r=proof("GRAPHICS-INIT-009.json")
        self.assertEqual([v['extent'] for v in r['negative']],[108,104])
        self.assertTrue(all(x['status']==0 and x['untouched_return_table'] for x in r['negative']))
        self.assertIn('00005808',r['driver_mode_continuation']['stop'])
        self.assertEqual(r['separate_stock_ole_call']['actual_registry_ingress']['ordinal'],461)

    def test_line_synthetic_negative_and_render_count(self):
        r=proof("STOCK-OFFSCREEN-LINE-009.json")
        self.assertEqual(r['pixel_stores'],261)
        self.assertEqual([x['pixel_stores'] for x in r['cases'][-2:]],[0,0])
        self.assertTrue(all(x['exact_abi_recurrence_verified'] for x in r['cases'][:-2]))

    def test_exact_abi_recurrence_and_independent_geo(self):
        x=(0,2,3,3,48,16,-1,0)
        coords=list(params_pixels(x))
        self.assertEqual(coords,[(2,3),(3,4),(4,4)])
        self.assertTrue(acceptable_pixel((0,0),(3,2),(1,1)))
        self.assertFalse(acceptable_pixel((0,0),(3,2),(1,3),slack=2))

    def test_bad_clip(self):
        for q in ((1,2,1,9),(-1,0,10,10),(0,0,10,H+1),(0,0,W+1,H)):
            self.assertFalse(rectangle_ok(q))
        self.assertTrue(rectangle_ok((0,0,W,H)))

    def test_private_png_is_row_major_existing_rgb565_and_valid_crc(self):
        frame=bytearray(background(0))
        struct.pack_into('<H',frame,0,0xf800)
        struct.pack_into('<H',frame,W*2,0xffff)   # PAD should not become RGB.
        struct.pack_into('<H',frame,PITCH,0x07e0)
        p=rgb565_png(bytes(frame));self.assertEqual(p[:8],b'\x89PNG\r\n\x1a\n')
        i=8; found={}
        while i<len(p):
            n,=struct.unpack_from('>I',p,i);k=p[i+4:i+8];b=p[i+8:i+8+n]
            self.assertEqual(zlib.crc32(k+b)&0xffffffff,struct.unpack_from('>I',p,i+8+n)[0])
            found[k]=b;i+=n+12
        self.assertEqual(struct.unpack('>2I5B',found[b'IHDR']),(W,H,8,2,0,0,0))
        data=zlib.decompress(found[b'IDAT'])
        self.assertEqual(data[:7],bytes([0,255,0,0,0,0,0]))
        self.assertEqual(data[3*W+1:3*W+5],bytes([0,0,255,0]))
        with self.assertRaises(ValueError): rgb565_png(frame[:-1])

    def test_real_source_receipts_remain_detached_and_linked(self):
        h=proof("HELD-SHARED-PLANE-009.json")
        o=proof("ORIGINAL-SHARED-PLANE-009.json")
        self.assertEqual((h['source']['graph_sha256'],h['source']['fea_sha256']),(MP0,FEA))
        self.assertEqual(o['source']['cell'],53586)
        self.assertGreater(len({r['kind'] for r in o['component_proof']['layers']}),2)
        for d in (h,o):
            self.assertFalse(d['actual_atlas_frame'])
            self.assertFalse(d['actual_native_surface'])
            r=d['component_proof']; layers=r['layers']
            self.assertEqual(r['before_background_sha256'],layers[0]['before_sha256'])
            self.assertEqual(r['final_plane_sha256'],layers[-1]['after_sha256'])
            self.assertEqual([x['after_sha256'] for x in layers[:-1]],[x['before_sha256'] for x in layers[1:]])
            self.assertNotEqual(r['final_plane_sha256'],d['alternate_component_proof']['final_plane_sha256'])

    def test_pinned_pen_up_negative_not_applied(self):
        x=proof("HELD-SHARED-PLANE-009.json")['component_proof']
        y=x['pen_up_negative']
        self.assertGreater(y['changed_pixels_if_illegitimately_joined'],0)
        self.assertNotEqual(y['incorrect_merged_plane_sha256'],x['final_plane_sha256'])
