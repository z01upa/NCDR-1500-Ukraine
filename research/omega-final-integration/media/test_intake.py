import unittest,tempfile,hashlib
from pathlib import Path
from intake import compare,msf
from test_integrity import sector

class Intake(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.a,self.b=[Path(t.name)/s for s in ['a','b']]
        self.data=sector(2)
        for folder in [self.a,self.b]:
            folder.mkdir()
            (folder/'disc.cue').write_text('FILE "disc.bin" BINARY\n TRACK 01 MODE2/2352\n INDEX 01 00:00:00\n')
            (folder/'disc.bin').write_bytes(self.data)
    def test_pair(self):
        r=compare(self.a,self.b)
        self.assertEqual(r['logical_sha256'],hashlib.sha256(self.data[24:2072]).hexdigest())
        self.assertEqual(r['release'],'NO_GO')
    def test_identity(self):
        with self.assertRaisesRegex(ValueError,'inode'):compare(self.a,self.a)
    def test_mismatch(self):
        (self.b/'disc.bin').write_bytes(bytes(2352))
        with self.assertRaisesRegex(ValueError,'frame 0'):compare(self.a,self.b)
    def test_bad_msf_despite_good_parity(self):
        for d in [self.a,self.b]:(d/'disc.bin').write_bytes(self.data*2)
        with self.assertRaisesRegex(ValueError,'MSF'):compare(self.a,self.b)
        self.assertEqual(msf(4350),bytes.fromhex('010000'))
    def test_bad_parity(self):
        self.data[-1]^=1
        for d in [self.a,self.b]:(d/'disc.bin').write_bytes(self.data)
        with self.assertRaisesRegex(ValueError,'ECC_Q'):compare(self.a,self.b)
    def test_multi(self):
        with (self.b/'disc.cue').open('a') as f:f.write('TRACK 02 AUDIO\n')
        with self.assertRaises(ValueError):compare(self.a,self.b)
