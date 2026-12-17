"""Synthetic 21-frame ISO9660 fixture wrapped in correctly addressed Mode 1 frames."""
import hashlib, json, subprocess, sys, tempfile, unittest
from pathlib import Path
from intake import msf
from integrity import SYNC
from test_integrity import parity

def dual(n,w):
    return n.to_bytes(w,'little')+n.to_bytes(w,'big')

def fixture():
    blocks=[bytearray(2048) for _ in range(21)]
    def rec(id):
        r=bytearray(34)
        r[0]=len(r); r[2:10]=dual(20,4); r[10:18]=dual(2048,4)
        r[25]=2; r[28:32]=dual(1,2); r[32:]=bytes((1,id))
        return r
    v=blocks[16]
    v[:7]=b'\x01CD001\x01';v[40:72]=b'SYNTHETIC'.ljust(32)
    v[80:88]=dual(len(blocks),4);v[120:124]=v[124:128]=dual(1,2)
    v[128:132]=dual(2048,2);v[132:140]=dual(10,4)
    v[140:144]=(18).to_bytes(4,'little');v[148:152]=(19).to_bytes(4,'big')
    v[156:190]=rec(0)
    blocks[17][:7]=b'\xffCD001\x01'
    for i,end in ((18,'little'),(19,'big')):
        blocks[i][:10]=b'\1\0'+(20).to_bytes(4,end)+(1).to_bytes(2,end)+b'\0\0'
    blocks[20][:68]=rec(0)+rec(1)
    return blocks

def wrap(lba,payload):
    m=bytearray(SYNC+msf(lba)+b'\1'+payload)
    crc=0
    for a in m:
        crc^=a
        for _ in range(8):crc=(crc>>1)^((-(crc&1)) & 0xd8018001)
    m.extend(crc.to_bytes(4,'little')+bytes(8))
    src=m[12:];p=parity(src,86,24,2,86)
    return m+p+parity(src+p,52,43,86,88)

class CLI(unittest.TestCase):
    def test_intake_cli(self):
        blocks=fixture()
        raw=b''.join(wrap(i,b) for i,b in enumerate(blocks))
        with tempfile.TemporaryDirectory() as d:
            folders=[Path(d)/n for n in ('a','b')]
            for folder in folders:
                folder.mkdir()
                (folder/'disc.bin').write_bytes(raw)
                (folder/'disc.cue').write_text('FILE "disc.bin" BINARY\n TRACK 01 MODE1/2352\n INDEX 01 00:00:00\n')
            s=subprocess.check_output([sys.executable,'-B',str(Path(__file__).with_name('intake.py')),*folders],text=True)
            result=json.loads(s)
            self.assertEqual(result['raw_sha256'],hashlib.sha256(raw).hexdigest())
            self.assertEqual(result['logical_sha256'],hashlib.sha256(b''.join(blocks)).hexdigest())
            iso=result['iso_primary']
            self.assertEqual(iso['image_sha256'],result['logical_sha256'])
            self.assertEqual(iso['volume_identifier'],'SYNTHETIC')
            self.assertEqual(iso['path_topology']['directories'],1)
            self.assertFalse(iso['ncdr_layout_indicator'])
            self.assertEqual(result['release'],'NO_GO')
