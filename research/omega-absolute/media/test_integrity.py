"""Synthetic deterministic sectors; independent parity generation by explicit GF inverse search."""
import tempfile,unittest
from pathlib import Path
from integrity import inspect,verify,SYNC
def parity(f,m,n,mult,step):
    out=[0]*(m*2)
    div={((x<<1)^x) ^ (0x11d if x&128 else 0):x for x in range(256)}
    def shift(x):return ((x<<1) ^ (0x11d if x&128 else 0))&255
    for j in range(m):
        idx=(j>>1)*mult+(j&1)
        a=b=0
        for _ in range(n):
            x=f[idx]
            a=shift(a^x); b^=x
            idx=(idx+step)%(m*n)
        out[j]=div[shift(a)^b]
        out[j+m]=out[j]^b
    return bytes(out)
def sector(mode):
    payload=bytes((x*31+x//17)&255 for x in range(2048))
    s=bytearray(SYNC+bytes((0,2,0,mode))+ (payload if mode==1 else bytes(8)+payload))
    r=0
    for x in (s if mode==1 else s[16:]):
        r^=x
        for _ in range(8):r=(r>>1)^((-(r&1)) & 0xd8018001)
    s.extend(r.to_bytes(4,'little'))
    if mode==1:s.extend(bytes(8))
    src=s[12:] if mode==1 else bytes(4)+s[16:]
    p=parity(src,86,24,2,86); q=parity(src+p,52,43,86,88)
    return s+p+q
class Test(unittest.TestCase):
    def test_modes(self):
        for m in (1,2):self.assertEqual(verify(sector(m),m),'OK')
    def test_faults(self):
        groups=[(0,'SYNC_MODE'),(400,'EDC'),(2069,'MODE1_RESERVED'),(2100,'ECC_P'),(2300,'ECC_Q')]
        for off,kind in groups:
            s=sector(1);s[off]^=1;self.assertEqual(verify(s,1),kind)
        s=sector(2);s[18]^=32;self.assertEqual(verify(s,2),'NOT_XA_FORM1')
    def test_file_window(self):
        with tempfile.TemporaryDirectory() as p:
            f=Path(p,'test.bin'); a=sector(1); b=bytearray(a);b[2300]^=1
            f.write_bytes(bytes(2352)+a+b)
            self.assertEqual(inspect(f,1,1,1)['bad'],{})
            self.assertFalse(inspect(f,1,1,1)['whole_track'])
            self.assertEqual(inspect(f,1,1)['first_errors'],[[1,'ECC_Q']])
            with self.assertRaises(ValueError):inspect(f,1,3)
