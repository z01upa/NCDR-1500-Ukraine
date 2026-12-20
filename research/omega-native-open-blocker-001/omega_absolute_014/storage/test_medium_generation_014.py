# SPDX-License-Identifier: MIT
"""Independent host contract tests. No ISO construction, guest patch or CD data."""
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import unittest
import zlib

import medium_generation_014 as m


class PureContract(unittest.TestCase):
    def test_epoch_c_interface(self):
        source=r'''
#include <assert.h>
#include "media_epoch_014.h"
int main(void) {
    MediaEpoch v={0};
    MediaTicket a={0}, b={0};
    assert(media_check(&v,&a)==MEDIA_CLOSED);
    assert(media_issue(&v,&a)==MEDIA_EMPTY && !a.open && !a.generation);
    assert(media_attach(&v) && !media_attach(&v) && v.generation==1);
    assert(media_issue(&v,&a)==MEDIA_OK && a.generation==1);
    assert(media_issue(&v,&b)==MEDIA_OK && media_check(&v,&b)==MEDIA_OK);
    media_close(&b);
    assert(media_check(&v,&a)==MEDIA_OK && media_check(&v,&b)==MEDIA_CLOSED);
    media_detach(&v);
    media_detach(&v);
    assert(media_check(&v,&a)==MEDIA_EMPTY && v.generation==1);
    assert(media_issue(&v,&b)==MEDIA_EMPTY && b.generation==1 && !b.open);
    assert(media_attach(&v) && media_check(&v,&a)==MEDIA_STALE);
    assert(media_issue(&v,&b)==MEDIA_OK && b.generation==2);
    assert(media_check(&v,&b)==MEDIA_OK);
    media_close(&a);
    assert(media_check(&v,&a)==MEDIA_CLOSED);
    media_detach(&v);
    v.generation=~0u;
    assert(!media_attach(&v) && !v.attached && v.generation==~0u);
}
'''
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "epoch"
            subprocess.run([os.environ.get("CC","cc"),"-std=c11","-O2","-Wall","-Wextra","-Werror",
                           "-I",m.HERE,"-x","c","-","-o",path],input=source.encode(),check=True)
            subprocess.run([path],check=True)

    def make_timeline(self):
        h=dict(zip(m.FIELDS,(m.MAGIC,100,0,m.DONE,0xeb14,0x023a00,0x023a00,0x052400,
                            2,2,2,3,3,4,1,3),strict=True))
        s=[dict(generation=1,sectors_start=0,sectors_after=25),
           dict(generation=2,sectors_start=25,sectors_after=53)]
        return h,s

    def test_frozen_timeline_pair(self):
        h,s=self.make_timeline()
        m.check_timeline(h,s,53)

    def test_mislabelled_or_discontinuous_lifetime_rejected(self):
        h,s=self.make_timeline()
        for idx,field,value in ((1,"generation",1),(1,"sectors_start",26),(0,"sectors_start",1),
                                (1,"sectors_after",54)):
            with self.subTest(idx=idx,field=field):
                ss=[dict(i) for i in s]
                ss[idx][field]=value
                with self.assertRaisesRegex(ValueError,"not continuous"):
                    m.check_timeline(h,ss,53)

    def test_missing_sense_or_unguarded_cursor_rejected(self):
        h,s=self.make_timeline()
        for key,different,reason in (("absent_read_sense",0,"status contrast"),
             ("stale_read",1,"zero-transfer controls"),("guards_ok",0,"zero-transfer controls"),
             ("no_cursor_read_negative",1,"zero-transfer controls")):
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,reason):
                m.check_timeline(dict(h,**{key:different}),s,53)

    def test_bounded_fea_decompress_requires_entire_exact_zlib_member(self):
        body=b"authored controlled bytes"*100
        encoded=zlib.compress(body)
        self.assertEqual(m.inflate(encoded,len(body)),body)
        for packed,size in ((encoded,len(body)-1),(encoded,len(body)+1),(encoded[:-1],len(body)),
                            (encoded+b"extra",len(body)),(encoded+encoded,len(body))):
            with self.subTest(length=len(packed),expected=size), self.assertRaises(ValueError):
                m.inflate(packed,size)

    def test_addressing_mirror_and_directory_bounds(self):
        rec=bytearray(34)
        rec[0]=34
        rec[2:10]=struct.pack("<I",23)+struct.pack(">I",23)
        rec[10:18]=struct.pack("<I",73)+struct.pack(">I",73)
        rec[32]=1
        rec[33]=ord("A")
        self.assertEqual(m.record(rec),(23,73,False))
        rec[9]^=1
        with self.assertRaisesRegex(ValueError,"extent mismatch"):
            m.record(rec)

    def make_reference_payload(self):
        packed=zlib.compress(b"fictitious FEA cell content to verify")
        ref=dict(db=[[30,2048],[37,2048]],named=[[22,128,22,128]]*4,
                 prefixes=[bytes([65+i])*128 for i in range(4)],cross=b"m"*m.MP0_LENGTH,
                 stored=packed,logical=zlib.decompress(packed),
                 fea_ext=[8192,len(packed),len(zlib.decompress(packed)),4])
        snapshot=dict(volume=m.MEDIA[0]//m.S,db=ref["db"],named=ref["named"],fea=ref["fea_ext"])
        pool=bytearray(m.FEA_BODY+len(packed))
        p=b"".join(ref["prefixes"])+ref["cross"]
        pool[:len(p)]=p
        pool[m.FEA_BODY:]=packed
        return ref,snapshot,pool

    def test_source_window_negative(self):
        ref,snapshot,pool=self.make_reference_payload()
        expected=m.compact_independent(ref)
        output=m.check_payload(ref,snapshot,pool)
        self.assertEqual(output["mp0_window"],expected["mp0_window"])
        self.assertEqual(output["fea_logical_sha256"],expected["fea_cell"]["logical_sha256"])
        pool[m.PREFIX*4]^=1
        with self.assertRaisesRegex(ValueError,"independent host bytes"):
            m.check_payload(ref,snapshot,pool)

    def test_wrong_flavor_rejected_without_trying_emulator(self):
        with self.assertRaisesRegex(ValueError,"exact authorized original"):
            m.exact_original(m.HERE/"medium_generation_014.c")

    def test_legacy_header_cannot_supply_media_state(self):
        words=[[8,112,112,0],[0,112,112,0x023a00],[8,112,112,0]]
        raw=bytearray(3*m.OBS_SIZE)
        for i,(profile,a,b,_) in enumerate(words):
            ofs=i*m.OBS_SIZE
            struct.pack_into(">H",raw,ofs+6,profile)
            raw[ofs+34]=a
            raw[ofs+66]=b
        rows=m.compare_optical(words,raw)
        self.assertEqual([x["profile"] for x in rows],[8,0,8])
        self.assertEqual(len({x["mode_sense_01_sha256"] for x in rows}),1)
        raw[m.OBS_SIZE+6]=1
        with self.assertRaisesRegex(ValueError,"diverge"):
            m.compare_optical(words,raw)


if __name__ == "__main__":
    unittest.main()
