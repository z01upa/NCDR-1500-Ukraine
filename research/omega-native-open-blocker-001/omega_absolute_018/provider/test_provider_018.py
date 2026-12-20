"""Synthetic/host checks only. Fixtures are not native observations or programs."""
from pathlib import Path
from tempfile import TemporaryDirectory
import ctypes as c
import hashlib
import os
import struct
import subprocess
import unittest

import provider_binary_018 as pe
import provider_evidence_018 as cap

API={a:{"named_export_present":True,"ordinal":i} for i,a in enumerate(sorted(pe.APP_APIS),30)}
MARKER=(0x38314650,2540,12,34,0,2,2,1,1,1)


def fake_image(machine=pe.SH4_PE, subsystem=pe.CE_GUI, version=(2,12), libs=None, dll=False):
    """Non-executed all-zero code region; only table placement is tested."""
    if libs is None:
        libs=[("COREDLL.DLL",tuple(sorted(pe.APP_APIS)))]
    a=bytearray(0xA00)
    def put(i,fmt,*x):
        struct.pack_into("<"+fmt,a,i,*x)
    a[0:2]=b"MZ"
    put(60,"I",128); a[128:132]=b"PE\0\0"
    put(132,"HHIIIHH",machine,1,0,0,0,224,2|(0x2000 if dll else 0))
    opt=152
    put(opt,"H",0x10B)
    put(opt+16,"I",0x1040)
    put(opt+48,"HH",*version)
    put(opt+68,"H",subsystem)
    put(opt+92,"I",16)
    put(opt+104,"II",0x1080,20*(len(libs)+1))
    s=376
    a[s:s+5]=b".text"
    put(s+8,"IIII",0x800,0x1000,0x800,0x200)
    put(s+36,"I",0x60000020)
    def off(rva):
        return rva-0x1000+0x200
    for j,(lib,names) in enumerate(libs):
        imp=0x1080+20*j
        l=0x1300+16*j
        lookup=0x1400+40*j
        iat=0x1500+40*j
        a[off(l):off(l)+len(lib)]=lib.encode()
        put(off(imp),"IIIII",lookup,0,0,l,iat)
        for i,name in enumerate(names):
            hint=0x1600+32*i+256*j
            token=0x80000000+name if type(name) is int else hint
            put(off(lookup)+4*i,"I",token); put(off(iat)+4*i,"I",token)
            if type(name) is str:
                a[off(hint)+2:off(hint)+2+len(name)]=name.encode()
    return bytes(a)


class Inspect(unittest.TestCase):
    def test_named_imports(self):
        r=pe.classify(fake_image(),API)
        self.assertTrue(r["passes_static_probe_contract"])
        self.assertFalse(r["executed"])
    def test_matching_ordinals(self):
        r=pe.classify(fake_image(libs=[("coredll.dll",tuple(v["ordinal"] for v in API.values()))]),API)
        self.assertTrue(r["passes_static_probe_contract"])
    def test_wrong_machine_same_api(self):
        self.assertFalse(pe.classify(fake_image(machine=0x1A2),API)["passes_static_probe_contract"])
    def test_wrong_abi_occurs_even_under_known_isa(self):
        b=bytearray(52)
        b[:6]=b"\x7fELF\x01\x01"
        struct.pack_into("<HH",b,16,1,42)
        r=pe.classify(bytes(b),API)
        self.assertEqual(r["machine"],42)
        self.assertFalse(r["passes_static_probe_contract"])
    def test_desktop_wrong_subsystem(self):
        self.assertFalse(pe.classify(fake_image(subsystem=2),API)["passes_static_probe_contract"])
    def test_requires_later_windows_ce(self):
        self.assertFalse(pe.classify(fake_image(version=(3,0)),API)["passes_static_probe_contract"])
    def test_dll_is_not_client(self):
        self.assertFalse(pe.classify(fake_image(dll=True),API)["passes_static_probe_contract"])
    def test_missing_required_import(self):
        self.assertFalse(pe.classify(fake_image(libs=[("coredll.dll",tuple(sorted(pe.APP_APIS))[1:])]),API)["passes_static_probe_contract"])
    def test_unobserved_tid_import(self):
        self.assertFalse(pe.classify(fake_image(libs=[("coredll.dll",(*sorted(pe.APP_APIS),"GetCurrentThreadId"))]),API)["passes_static_probe_contract"])
    def test_ambiguous_import_descriptor(self):
        b=bytearray(fake_image())
        struct.pack_into("<I",b,0x284,1)
        with self.assertRaisesRegex(ValueError,"bound"):
            pe.classify(bytes(b),API)
    def test_truncated_rva(self):
        b=fake_image()
        with self.assertRaisesRegex(ValueError,"outside"):
            pe.classify(b[:0x950],API)
    def test_inconsistent_iat(self):
        b=bytearray(fake_image())
        struct.pack_into("<I",b,0x700,0x1604)
        with self.assertRaisesRegex(ValueError,"differ"):
            pe.classify(bytes(b),API)


class Stream(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        here=Path(__file__).resolve().parent
        p=Path(cls.tmp.name)/"stream.so"
        subprocess.run([os.getenv("CC","cc"),"-std=c89","-O2","-pedantic","-Wall","-Wextra","-Werror",
                        "-fPIC","-shared",str(here/"provider_stream_018.c"),"-o",str(p)],check=True)
        cls.lib=c.CDLL(str(p))
        cls.lib.p18_stream.argtypes=[cap.READ,c.c_void_p,c.c_uint32,c.c_uint32,c.c_uint32,c.POINTER(c.c_ubyte),c.POINTER(cap.Record)]
        cls.lib.p18_stream.restype=c.c_int

    def read(self,data,length=None,first=0,limit=100000,io_error=False,overshoot=False,expected=None):
        state=[0,[]]
        @cap.READ
        def reader(_h, out, request, n, e):
            raw=data[state[0]:state[0]+min(limit,request)]
            state[0]+=len(raw)
            state[1].append((request,len(raw)))
            if io_error:
                e[0]=23; return 0
            if raw: c.memmove(out,raw,len(raw))
            n[0]=request+1 if overshoot else len(raw)
            e[0]=0
            return 1
        f=cap.Record()
        f.generation=1; f.handle=0
        b=(c.c_ubyte*8192)()
        d=len(data) if length is None else length
        status=self.lib.p18_stream(reader,None,d,d if expected is None else expected,first,b,c.byref(f))
        return status,f,state[1]

    def test_sha_known_vectors_and_adjacent_padding(self):
        for n in (0,3,55,56,63,64,65,4097,8191,8192,8193,22665):
            raw=b"abc" if n==3 else bytes((i%251 for i in range(n)))
            ok,r,_=self.read(raw)
            self.assertEqual((ok,r.status,r.eof),(1,1,1),n)
            self.assertEqual(bytes(r.digest),hashlib.sha256(raw).digest(),n)
    def test_explicit_consecutive_read_without_seek(self):
        b=b"r"*6663
        ok,r,h=self.read(b,first=64)
        self.assertTrue(ok)
        self.assertEqual(h,[(64,64),(6599,6599),(1,0)])
        self.assertEqual(bytes(r.prefix),hashlib.sha256(b[:64]).digest())
    def test_short_first_can_never_count_as_rom(self):
        ok,r,_=self.read(b"x"*6663,first=64,limit=63)
        self.assertEqual((ok,r.status,r.eof),(0,4,0))
    def test_short_rest_can_never_count_as_rom(self):
        ok,r,h=self.read(b"x"*6663,first=64,limit=100)
        self.assertEqual(h,[(64,64),(6599,100)])
        self.assertEqual((ok,r.status),(0,4))
    def test_short_read_loop_for_ordinary_files(self):
        b=b"p"*32768
        ok,r,_=self.read(b,limit=107)
        self.assertTrue(ok)
        self.assertEqual(bytes(r.digest),hashlib.sha256(b).digest())
    def test_early_eof_digest_not_published(self):
        ok,r,_=self.read(b"x"*31,length=35)
        self.assertEqual((ok,r.status,bytes(r.digest)),(0,4,bytes(32)))
    def test_extra_byte_digest_not_published(self):
        ok,r,_=self.read(b"x"*31,length=30)
        self.assertEqual((ok,r.status,bytes(r.digest)),(0,5,bytes(32)))
    def test_declared_length_must_match_before_reads(self):
        ok,r,h=self.read(b"x"*31,expected=30)
        self.assertEqual((ok,r.status,h),(0,3,[]))
    def test_impossible_return_length(self):
        ok,r,_=self.read(b"x"*31,overshoot=True)
        self.assertEqual((ok,r.status),(0,6))
    def test_io_error_separate_from_eof(self):
        ok,r,_=self.read(b"x"*31,io_error=True)
        self.assertEqual((ok,r.status,r.error,r.eof),(0,2,23,0))
    def test_same_prefix_is_not_same_complete_file(self):
        _,a,_=self.read(b"x"*6663,first=64)
        _,b,_=self.read(b"x"*6662+b"y",first=64)
        self.assertEqual(bytes(a.prefix),bytes(b.prefix))
        self.assertNotEqual(bytes(a.digest),bytes(b.digest))


class Capture(unittest.TestCase):
    def fixture(self):
        # Surrogate expected bytes; never exact ROM or actual boot data.
        da=hashlib.sha256(b"fictional app content x").digest()
        hd=hashlib.sha256(b"fictional prefix").digest()
        spec={"rom":{"bytes":6663,"sha256":da.hex(),"probe_windows":[{"sha256":hd.hex()}]}}
        raw=cap.HEAD.pack(*MARKER)
        raw+=b"".join(cap.RECORD.pack(g,5,6663,6663,3,64,1,1,0,hd,da) for g in (1,2))
        raw+=bytes(cap.RECORD.size*23)
        return raw,spec
    def test_matching_fixture_is_not_acceptance(self):
        a,b=self.fixture()
        r=cap.reconcile(a,b)
        self.assertEqual((r["matched_rom_digests"],r["new_gates_promoted"]),(2,[]))
    def test_digest_mismatch_held(self):
        a,b=self.fixture()
        b["rom"]["sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"report mismatch"):
            cap.reconcile(a,b)
    def test_foreign_open_generation_held(self):
        a,b=self.fixture()
        changed=bytearray(a)
        struct.pack_into("<I",changed,cap.HEAD.size+cap.RECORD.size,1)
        with self.assertRaisesRegex(ValueError,"report mismatch"):
            cap.reconcile(bytes(changed),b)


if __name__=="__main__":
    unittest.main()
