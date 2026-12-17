import io,math,shutil,struct,unittest,wave
import oki_lab as o
class TestOki(unittest.TestCase):
    def test_size(self):
        self.assertEqual(o.encode([0]*8),b'\x08'*4)
    @unittest.skipUnless(shutil.which('ffmpeg'),'needs ffmpeg')
    def test_roundtrip(self):
        b=io.BytesIO()
        with wave.open(b,'wb') as w:
            w.setparams((1,2,17640,0,'NONE','not compressed'))
            w.writeframes(struct.pack('<4001h',*(int(10000*math.sin(i*.13)) for i in range(4001))))
        raw,snr=o.convert(b.getvalue())
        self.assertEqual(len(raw),2004)
        self.assertGreater(snr,20)
