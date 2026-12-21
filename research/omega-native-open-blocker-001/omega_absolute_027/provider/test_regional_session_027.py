"""New 027 logical fanout, slice-boundary and integrity controls (not reused CE tests)."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from regional_session_027 import Bundle,CHUNK,pack,scan,sha,read_s5
BASE=Path(os.environ['OMEGA_BASE'])
class Integration(unittest.TestCase):
    def setUp(self):
        self._tmp=tempfile.TemporaryDirectory();self.addCleanup(self._tmp.cleanup)
        self.d=Path(self._tmp.name);self.n=self.d/'bytes'
        self.payload=bytes(range(251))*(3*CHUNK//251+17)
        self.n.write_bytes(self.payload);self.zero=self.d/'zero';self.zero.write_bytes(b'')
        self.members={'F.LARGE':(self.n,len(self.payload),sha(self.payload)),
                      'A.EMPTY':(self.zero,0,sha(b''))}
    def make(self,edition='A',members=None):
        dest=self.d/edition
        pin=pack(BASE,dest,'fixture',sha(b'geometry'),edition,members or self.members)
        return Bundle(BASE,dest,pin)
    def test_sector_block_end_and_independent_reopen(self):
        with self.make() as s,s.open('F.LARGE') as a,s.open('F.LARGE') as b,s.open('A.EMPTY') as z:
            self.assertEqual(z.read(1),b'')
            for i in (0,1,2047,2048,65535,65536,CHUNK-1,CHUNK,len(self.payload)-3,len(self.payload)):
                a.seek(i);self.assertEqual(a.read(9),self.payload[i:i+9])
                self.assertEqual(b.tell(),0)
            self.assertEqual(a.read(1),b'')
            a.seek(0);self.assertEqual(a.read(CHUNK+71),self.payload[:CHUNK+71])
            with self.assertRaises(ValueError): b.seek(len(self.payload)+1)
            with self.assertRaises(ValueError): b.seek(-1)
            self.assertEqual(b.read(8),self.payload[:8]);self.assertEqual(scan(s,65537)['bytes'],len(self.payload))
    def test_single_session_over_256_virtual_members(self):
        for i in range(322):
            p=self.d/f'x{i}'; v=i.to_bytes(4,'little');p.write_bytes(v)
            self.members[f'SHARD.{i:04}']=(p,len(v),sha(v))
        with self.make() as s:
            self.assertEqual(len(s.keys()),324)
            for i in reversed(range(322)):
                with s.open(f'SHARD.{i:04}') as f:self.assertEqual(f.read(),i.to_bytes(4,'little'))
    def test_foreign_edition_identical_member_bytes_and_closed_parent(self):
        with self.make('A') as a,self.make('B') as b:
            old=a.open('F.LARGE');binding=a.bind('F.LARGE')
            with self.assertRaises(ValueError): b.open(binding)
            self.assertEqual(b.stat('F.LARGE')['sha256'],binding.sha256)
        with old:self.assertEqual(old.read(19),self.payload[:19])
        with self.assertRaises(ValueError):a.open(binding)
    def test_wrong_hash_partial_missing_and_extent_refusal(self):
        for tag,rows in [('wrong',{'K':(self.n,len(self.payload),sha(b'unrelated'))}),
                         ('short',{'K':(self.n,len(self.payload)+1,sha(self.payload))})]:
            with self.assertRaises(ValueError):self.make(tag,rows)
            self.assertFalse((self.d/tag).exists())
        with self.make() as a:
            with self.assertRaises(FileNotFoundError):a.open('UNDECLARED')
            with a.open('A.EMPTY') as f:
                with self.assertRaises(ValueError):read_s5(f,0)
    def test_stale_and_corrupt_anchors(self):
        with self.make() as a:
            pin=a.pin
            with (self.d/'A'/'DATA.PACK').open('r+b') as f:f.write(b'X')
            with self.assertRaises(ValueError):Bundle(BASE,self.d/'A',pin)
            with a.open('F.LARGE') as f:self.assertEqual(f.read(17),self.payload[:17])
            with self.assertRaises(ValueError):Bundle(BASE,self.d/'A',sha(b'unrelated'))
    def test_slices_do_not_bleed_and_little_endian_s5(self):
        t=self.d/'s5';t.write_bytes(bytes.fromhex('fe00790034120000'))
        self.members['E.S5']=(t,8,sha(t.read_bytes()))
        with self.make() as s,s.open('E.S5') as f:
            self.assertEqual(read_s5(f,0),(254,121,4660))
            f.seek(-3,2);self.assertEqual(f.read(1024),t.read_bytes()[-3:]);self.assertEqual(f.read(100),b'')
if __name__=='__main__':unittest.main(verbosity=2)
