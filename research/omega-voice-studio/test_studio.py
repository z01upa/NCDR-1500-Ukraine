from array import array
from io import BytesIO
from pathlib import Path
import base64
import shutil
from struct import pack_into
import tempfile
import unittest
from zipfile import ZipFile

import studio as s

def wav():
    raw=array('h',[0]*4000+[1500,-2300]*4000+[0]*4000)
    if __import__('sys').byteorder!='little':raw.byteswap()
    b=BytesIO()
    with __import__('wave').open(b,'wb') as f:
        f.setparams((1,2,s.RATE,0,'NONE','PCM'));f.writeframes(raw.tobytes())
    return b.getvalue()

def structural(endian):
    b=bytearray(1944)
    pack_into(endian+'II',b,4,1940,1)
    pack_into(endian+'II',b,64,1940,1944)
    if endian=='>':b[12:20]=b'E2MCNHOB'
    return bytes(b)

class VoiceStudio(unittest.TestCase):
    def test_catalog_ids_and_ukrainian_units(self):
        c=s.catalog()
        self.assertEqual(len(c),84)
        self.assertTrue(set(s.phrases('uk'))<=set(c))
        self.assertIn('один кілометр',c['left_1000m'])
        self.assertIn('два кілометри',c['left_2000m'])
        self.assertIn('півтора кілометра',c['later_1500_right'])
        self.assertIn('другим з’їздом',c['roundabout_2'])
        self.assertTrue(set(s.DEMO)<=set(c))

    def test_original_indices_not_track_decoding(self):
        for endian in ('<','>'):
            r=s.stock_structure(structural(endian))
            self.assertIsNone(r['codec'])
            self.assertIsNone(r['native_ids'])
            self.assertEqual(r['offsets'],(1940,1944))
            self.assertFalse(r['exportable_audio'])
            with self.assertRaises(ValueError):s.stock_structure(structural(endian)+b'\x00\x00')
            with self.assertRaises(ValueError):s.kind(structural(endian))
        broken=bytearray(structural('>'));broken[20]=1
        with self.assertRaises(ValueError):s.stock_structure(broken)

    def test_wav_header_and_normalization(self):
        b=wav();self.assertEqual(s.wav_header(b)['rate_hz'],s.RATE)
        with self.assertRaises(ValueError):s.wav_header(b[:-1])
        a=array('h',[0]*s.RATE)
        with self.assertRaises(ValueError):s.normalize(a)

    @unittest.skipUnless(shutil.which('ffmpeg'),'FFmpeg required')
    def test_local_pipeline_and_rejects_pack_tamper(self):
        b=wav();clip={'format':'wav','source':'self_recording','rights':'local consent record',
                      'base64':base64.b64encode(b).decode()}
        p={'name':'test','schema':s.PROFILE,'version':1,'clips':{'left':clip}}
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'preview.zip';bad=Path(d)/'bad.zip'
            with self.assertRaisesRegex(ValueError,'missing'):
                s.make_pack(p,path)
            self.assertFalse(path.exists())
            proof=s.make_pack(p,path,preview=True)
            self.assertEqual(proof['missing'],83)
            self.assertFalse(proof['native_accepted'])
            self.assertEqual(proof,s.verify_pack(path))
            with ZipFile(path) as src,ZipFile(bad,'x') as dst:
                for n in src.namelist():
                    dst.writestr(n,src.read(n)+(b'\x00' if n.endswith('.wav') else b''))
            with self.assertRaises(ValueError):
                s.verify_pack(bad)

    @unittest.skipUnless(shutil.which('ffmpeg'),'FFmpeg required')
    def test_wrapped_oki_control_not_raw_dat(self):
        import math
        from oki_lab import encode,wrap
        wrapped=wrap(encode([round(1100*math.sin(i*.042)) for i in range(9008)]))
        self.assertEqual(s.wav_header(wrapped)['format_tag'],16)
        out,_=s.normalize(s.ffdecode(wrapped))
        self.assertEqual(s.inspect_audio(out)['rate_hz'],22050)
