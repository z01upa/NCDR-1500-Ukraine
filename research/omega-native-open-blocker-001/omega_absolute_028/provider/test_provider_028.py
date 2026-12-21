"""Directed functional and failure controls on actual inert H26 pages; never touches a device."""
import hashlib
import io
import json
import os
from pathlib import Path
import random
import struct
import tempfile
import unittest
import zlib
from container_reader_028 import Reader,FeaReader,ZipLogical,decode,split_page,validate
from resource_provider_028 import Provider,baseline
BASE=Path(os.environ['OMEGA_BASE']).resolve()
FILE=BASE/'research/omega-native-open-blocker-001/map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab'
H='2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
G='b7249f6f7723f0b5b564f7f4bbef624c1103c7e28de44d4daf158a3357453504'
def zr(raw,alter=0):
    pages=[raw[i:i+3072] for i in range(0,len(raw),3072)]
    wire=[min((p,zlib.compress(p)),key=len) for p in pages]
    if alter:wire[0]+=b'\0'
    cursor=16+4*(len(wire)+1);offsets=[cursor]
    for w in wire:offsets.append(offsets[-1]+len(w))
    return struct.pack('<4sIII',b'zip\1',3072,len(raw),max(map(len,wire)))+struct.pack('<'+'I'*len(offsets),*offsets)+b''.join(wire)
class Test(unittest.TestCase):
    def setUp(self):
        self.data=FILE.read_bytes();self.assertEqual(hashlib.sha256(self.data).hexdigest(),H)
    def r(self,data=None):
        b=self.data if data is None else data
        return Reader(lambda:io.BytesIO(b),len(b),rd_count=2976)
    def test_reversing_stored_extents_does_not_renumber_catalog_at_random_access(self):
        orig=self.r();new=bytearray(self.data[:orig.payload_start])
        for i in reversed(range(len(orig.rows))):
            r=orig.rows[i];struct.pack_into('<I',new,114+24*i+16,len(new))
            new+=self.data[r.offset:r.offset+r.stored]
        twin=self.r(bytes(new))
        self.assertNotEqual(twin.rows[0].offset,orig.rows[0].offset)
        self.assertEqual(twin.audit()['ordinal_page_sha256'],G)
        self.assertEqual(twin.section(0,5),orig.section(0,5))
    def test_alias_gap_tail_and_aux_are_refused(self):
        for loc in (114+16,114+24+16,114+82*24,112,90):
            b=bytearray(self.data);b[loc]^=1
            with self.subTest(loc=loc),self.assertRaises(ValueError):self.r(b)
        with self.assertRaises(ValueError):self.r(self.data+b'\0')
    def test_inflation_exactness_and_page_framing(self):
        raw=self.r().page(0);packed=zlib.compress(raw)
        for b,n in ((packed[:-1],len(raw)),(packed+b'\0',len(raw)),(packed,len(raw)-1)):
            with self.assertRaises(ValueError):decode(b,n)
        for k in (0,8,44):
            b=bytearray(raw);b[k:k+2]=b'\xff\xff'
            with self.assertRaises(ValueError):split_page(b)
    def test_s4_s5_s7_broken_pointer(self):
        r=self.r();raw=r.page(0);offsets,_=split_page(raw)
        for offset,size in ((offsets[4]+4,2),(offsets[5]+6,2),(offsets[7]+3,4)):
            b=bytearray(raw);b[offset:offset+size]=b'\xff'*size
            with self.subTest(offset=offset),self.assertRaises(ValueError):validate(b,r.rows[0].bounds,2976)
    def test_cross_block_random_zip_with_raw_last_and_eof(self):
        raw=b'X'*3072+random.Random(28).randbytes(3072)+b'?'*100
        wire=zr(raw)
        with ZipLogical(io.BytesIO(wire),len(wire)) as a,ZipLogical(io.BytesIO(wire),len(wire)) as b:
            self.assertEqual(a.d[2]-a.d[1],3072)
            for at in (3071,6143,6144,0,len(raw)):
                a.seek(at);self.assertEqual(a.read(21),raw[at:at+21]);self.assertEqual(b.tell(),0)
            self.assertEqual(a.read(1),b'')
            with self.assertRaises(ValueError):a.seek(len(raw)+1)
        with self.assertRaises(ValueError):a.read(1)
        bad=zr(raw,1)
        with ZipLogical(io.BytesIO(bad),len(bad)) as a,self.assertRaises(ValueError):a.read(10)
    def test_same_bytes_different_edition_tokens(self):
        reg=baseline(BASE)
        with tempfile.TemporaryDirectory() as tmp:
            def b(label):
                root=Path(tmp)/label
                pin=reg.pack(BASE,root,'hist',G,label,{'MP0':(FILE,len(self.data),H)})
                return reg.Bundle(BASE,root,pin)
            with b('A') as a,b('B') as bb:
                aa,bb=Provider(a),Provider(bb);q=aa.qualify('MP0',H)
                with self.assertRaises(ValueError):bb.open_member(q)
                with self.assertRaises(ValueError):aa.open_mp0('MP0',expected_sha256=G,rd_count=2976)
                with self.assertRaises(ValueError):bb.bind_contract(edition_pin=a.pin,geometry_sha256=G,layout='B',members={'MP0':H})
                with self.assertRaises(FileNotFoundError):aa.open_member('ZONE.CFG')
                with self.assertRaises(ValueError):aa.open_zip1('MP0',expected_sha256=H)
                with aa.open_member(q) as f,aa.open_member(q) as other:
                    f.seek(100);self.assertEqual(other.tell(),0)
    def test_fea_corrupt_cell_offset_and_terminal(self):
        path=os.environ.get('O28_FEA')
        if not path:self.skipTest('set O28_FEA to the authored test FEA')
        raw=Path(path).read_bytes();v=FeaReader(lambda:io.BytesIO(raw),len(raw))
        for k in (404,404+10*len(v.layers[0]),88):
            buf=bytearray(raw);buf[k]^=1
            with self.assertRaises(ValueError):FeaReader(lambda:io.BytesIO(buf),len(buf))
    def test_single_random_page_io_excludes_rest_of_container(self):
        total=[0]
        class Count(io.BytesIO):
            def read(self,n=-1):
                self.assert_limit(n)
                x=super().read(n);total[0]+=len(x);return x
            def assert_limit(self,n):
                if n<0 or n>65535:raise RuntimeError('whole file read')
        r=Reader(lambda:Count(self.data),len(self.data),rd_count=2976)
        before=total[0];row=r.rows[37];r.page(37)
        self.assertEqual(total[0]-before,row.stored);self.assertLess(total[0],len(self.data)//10)
if __name__=='__main__':unittest.main(verbosity=2)
