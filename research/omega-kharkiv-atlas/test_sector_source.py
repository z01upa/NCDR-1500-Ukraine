from io import BytesIO
import unittest
from sector_source import SYNC, Track

def wrap(mode,data):
    if mode=='MODE1/2048': return data
    h = SYNC+bytes(3)+bytes([int(mode[4])])
    return (h+(bytes(8) if mode[4]=='2' else b'')+data).ljust(2352,b'\0')

class TrackTests(unittest.TestCase):
    def test_equivalence(self):
        payload = bytes(range(256))*24
        for mode in ['MODE1/2352','MODE2/2352','MODE1/2048']:
            buf = b''.join(wrap(mode,d) for d in [bytes(2048),payload[:2048],payload[2048:4096],payload[4096:]])
            t = Track(BytesIO(buf),mode,1)
            for pos in [0,1,2047,2048,4095,6143,6144]:
                for length in [0,1,31,2049,6144]:
                    t.seek(pos)
                    self.assertEqual(t.read(length), payload[pos:pos+length])
    def test_frame_errors(self):
        m='MODE2/2352'
        for offsets in [[0],[15],[16],[18,22]]:
            b=bytearray(wrap(m,bytes(2048)))
            for i in offsets: b[i]^=32
            with self.assertRaises(ValueError): Track(BytesIO(b),m).read(1)
    def test_bounds(self):
        for count,base in [(2047,0),(2048,-1),(2048,1)]:
            with self.assertRaises(ValueError): Track(BytesIO(bytes(count)),'MODE1/2048',base)
        t=Track(BytesIO(bytes(2048)),'MODE1/2048')
        with self.assertRaises(ValueError): t.seek(2049)
        with self.assertRaises(ValueError): t.read(-1)
