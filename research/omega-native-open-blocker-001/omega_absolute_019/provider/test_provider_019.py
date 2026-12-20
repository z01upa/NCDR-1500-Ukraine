"""Independent ABI/lifecycle tests. All transports and payloads here are authored."""
from __future__ import annotations
import ctypes as c
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from provider_evidence_019 import HEAD, FRAME, ROW, STREAM, DETAIL, reconcile

HERE=Path(__file__).resolve().parent
DEFAULT18=HERE.parent.parent/"omega_absolute_018"/"provider"
P18=Path(os.environ.get("OMEGA019_P18", str(DEFAULT18)))
U=c.c_uint32
UP=c.POINTER(U)
B=c.c_ubyte
BP=c.POINTER(B)
CTX=c.c_void_p
A=c.CFUNCTYPE(c.c_int,CTX,U,UP,UP)
O=A
S=c.CFUNCTYPE(c.c_int,CTX,U,UP,UP,UP)
R=c.CFUNCTYPE(c.c_int,CTX,U,BP,U,UP,UP)
C=c.CFUNCTYPE(c.c_int,CTX,U,UP)
NONCE="1234abcd87654321"
TEST_CANDIDATE_SHA="3e"*32
ROM=bytes(i%251 for i in range(6663))
H=54
ABSENT=0xffffffff
HASH=lambda x:hashlib.sha256(x).hexdigest()


class Api(c.Structure):
    _fields_=[("attr",A),("open",O),("size",S),("read",R),("close",C)]


class HostTransport:
    """Authored test transport. No production files, runtime, or file handles."""
    def __init__(self,optical=False, fault=None):
        self.fault=fault
        self.live=None
        self.cursor=0
        self.trace=[]
        self.problems=[]
        self.objects={0:ROM}
        if optical:
            self.objects.update({i+2:bytes(((x+i)%251) for x in range(9017+i))
                                 for i in range(23)})
        self.api=Api(A(self.attr),O(self.open),S(self.size),R(self.read),C(self.close))
        self.sizes=(U*23)(*(len(self.objects[i+2]) for i in range(23))) if optical else None
        self.base={"rom":{"bytes":len(ROM),"sha256":HASH(ROM),
                          "probe_windows":[{"sha256":HASH(ROM[:64])}]},
                   "media":{"physical_db_members":{
                       f"TEST{i:02d}":{"bytes":len(self.objects[i+2]),"sha256":HASH(self.objects[i+2])}
                       for i in range(23) if optical}}}

    def attr(self,_,slot,a,e):
        self.trace.append(("attr",slot))
        if self.fault=="attributes":
            a[0]=0xffffffff; e[0]=123; return 0
        a[0]=0x40 if slot==0 else 1; e[0]=0
        if self.fault=="not-rom" and slot==0:a[0]=1
        if self.fault=="rom-module" and slot==0:a[0]=0x2040
        if self.fault=="directory" and slot==0:a[0]=0x50
        return 1

    def open(self,_,slot,h,e):
        self.trace.append(("open",slot))
        if self.live is not None:self.problems.append("open before close")
        if slot==1 and self.fault not in ("present","missing-close"):
            h[0]=ABSENT; e[0]=5 if self.fault=="access-denied" else 2
            return 0
        if self.fault=="open-error":
            h[0]=ABSENT; e[0]=5; return 0
        if self.fault=="null-handle":
            h[0]=0; e[0]=5; return 1
        self.live=slot; self.cursor=0; self.calls=0
        h[0]=H; e[0]=0
        return 1

    def size(self,_,h,lo,hi,e):
        self.trace.append(("size",self.live,h))
        if h!=H or self.live is None:self.problems.append("size after close")
        if self.fault=="size-error":
            lo[0]=0xffffffff; hi[0]=0; e[0]=5; return 0
        lo[0]=len(self.objects[self.live]); hi[0]=0; e[0]=0
        if self.fault=="size-high":hi[0]=1
        if self.fault=="size-low":lo[0]-=1
        return 1

    def read(self,_,h,out,q,got,e):
        self.trace.append(("read",self.live,h,self.cursor,q))
        if h!=H or self.live is None:self.problems.append("read after close")
        self.calls+=1
        b=self.objects[self.live][self.cursor:self.cursor+q]
        if self.fault in ("read-error","read-error-close-error") and self.calls==2:
            got[0]=0; e[0]=5; return 0
        if self.fault=="first-short" and self.calls==1:b=b[:-1]
        if self.fault=="next-short" and self.calls==2:b=b[:-1]
        if self.fault=="extra-byte" and self.calls==3:b=b"X"
        if self.fault=="over-report" and self.calls==1:
            got[0]=q+1; e[0]=0; return 1
        if self.fault=="optical-short" and self.live>=2:b=b[:100]
        c.memmove(out,b,len(b)); got[0]=len(b); e[0]=0
        self.cursor+=len(b)
        return 1

    def close(self,_,h,e):
        self.trace.append(("close",self.live,h))
        if h!=H or self.live is None:self.problems.append("invalid close")
        cur=self.live; self.live=None
        if self.fault in ("close-error","read-error-close-error") or (cur==1 and self.fault=="missing-close"):
            e[0]=6; return 0
        e[0]=0; return 1


class Capture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work=tempfile.TemporaryDirectory()
        lib=Path(cls.work.name)/"libown_provider.so"
        cmd=[os.environ.get("CC","cc"),"-std=c89","-pedantic","-Wall","-Wextra","-Werror",
             "-O"+os.environ.get("OMEGA019_OPT","2"),"-fPIC","-shared","-I",str(P18),
             str(HERE/"provider_capture_019.c"),str(P18/"provider_stream_018.c"),"-o",str(lib)]
        subprocess.run(cmd,check=True,capture_output=True,text=True)
        f=c.CDLL(str(lib)).p19_capture
        f.argtypes=[c.POINTER(Api),CTX,U,U,UP,U,BP,BP]; f.restype=c.c_int
        cls.f=f

    @classmethod
    def tearDownClass(cls):cls.work.cleanup()

    def capture(self,optical=False,fault=None):
        host=HostTransport(optical,fault)
        frame=(B*FRAME)(); buffer=(B*8192)()
        ok=self.f(c.byref(host.api),None,0x1234abcd,0x87654321,host.sizes,
                  23 if optical else 0,buffer,frame)
        self.assertEqual(host.problems,[])
        return host,ok,bytes(frame)

    def reference(self,h,frame,optical=False):
        return reconcile(frame,h.base,NONCE,optical,TEST_CANDIDATE_SHA)

    def test_exact_rom_events_then_close_then_reopen_and_absence(self):
        h,ok,frame=self.capture()
        self.assertEqual(ok,1)
        rom=[("attr",0),("open",0),("size",0,H),
             ("read",0,H,0,64),("read",0,H,64,6599),("read",0,H,6663,1),("close",0,H)]
        self.assertEqual(h.trace,rom+rom+[("open",1)])
        d=self.reference(h,frame)
        self.assertEqual(list(d["files"]),["ROM#1","ROM#2"])
        self.assertTrue(d["app_report_matches_pinned_reference"])
        self.assertFalse(d["genuine_session_verified"])
        self.assertFalse(d["w32a_verified"])
        self.assertFalse(d["data_manager_verified"])
        self.assertEqual(d["new_gates_promoted"],[])

    def test_bounded_optical_complete(self):
        h,ok,frame=self.capture(True)
        self.assertEqual(ok,1)
        d=self.reference(h,frame,True)
        self.assertEqual(len(d["files"]),25)
        self.assertEqual(len([x for x in h.trace if x[0]=="close"]),25)
        self.assertFalse(d["cdfs_verified"])

    def test_valid_short_optical_reads_are_not_rom_reads(self):
        h,ok,frame=self.capture(True,"optical-short")
        self.assertEqual(ok,1)
        self.assertTrue(self.reference(h,frame,True)["app_report_matches_pinned_reference"])

    def test_no_fake_success_from_missing_or_wrong_nonce(self):
        h,ok,frame=self.capture()
        self.assertEqual(ok,1)
        for value in ("0000000000000000","1234abcd87654320","xyz","1234abcd\\n7654321"):
            with self.subTest(value=value),self.assertRaises(ValueError):
                reconcile(frame,h.base,value,False,TEST_CANDIDATE_SHA)

    def test_wrong_code_digest_input_is_rejected(self):
        h,_,frame=self.capture()
        with self.assertRaises(ValueError):
            reconcile(frame,h.base,NONCE,False,"hash?")
        d=reconcile(frame,h.base,NONCE,False,"01"*32)
        # The frame has no trusted executable identity field; a separately named
        # digest can never promote it or establish the recorded candidate ran.
        self.assertFalse(d["genuine_session_verified"])

    def test_wrong_scope_rejected(self):
        h,_,frame=self.capture(True)
        with self.assertRaises(ValueError): self.reference(h,frame)

    def test_each_failure_yields_explicit_normal_lifecycle(self):
        want={"attributes":(7,False),"not-rom":(7,False),"rom-module":(7,False),
              "directory":(7,False),"open-error":(8,False),"null-handle":(8,False),
              "size-error":(3,True),"size-high":(3,True),"size-low":(3,True),
              "read-error":(2,True),"first-short":(4,True),"next-short":(4,True),
              "over-report":(6,True),"extra-byte":(5,True),"close-error":(9,True)}
        for fault,(status,closed_was_attempted) in want.items():
            with self.subTest(fault=fault):
                h,ok,frame=self.capture(fault=fault)
                self.assertEqual(ok,0)
                row=self.reference(h,frame)["files"]["ROM#1"]
                self.assertEqual(row["status"],status)
                self.assertEqual(row["close_attempted"],closed_was_attempted)
                if closed_was_attempted:self.assertEqual(h.trace[-1],("close",0,H))

    def test_read_and_close_failure_are_retained_independently(self):
        h,ok,f=self.capture(fault="read-error-close-error")
        self.assertEqual(ok,0)
        row=self.reference(h,f)["files"]["ROM#1"]
        self.assertEqual(row["status"],2)
        self.assertFalse(row["close_observed_success"])
        record=STREAM.unpack_from(f,HEAD.size)
        detail=DETAIL.unpack_from(f,HEAD.size+STREAM.size)
        self.assertEqual((record[8],detail[-1]),(5,6))

    def test_expected_not_found_is_not_access_denied(self):
        for fault in ("access-denied","present","missing-close"):
            with self.subTest(fault=fault):
                h,ok,frame=self.capture(True,fault)
                self.assertEqual(ok,0)
                d=self.reference(h,frame,True)
                self.assertFalse(d["not_found_observed"])
                self.assertFalse(d["app_report_matches_pinned_reference"])
                self.assertEqual(len(d["files"]),2)
                self.assertNotIn(("open",2),h.trace)
                if fault!="access-denied":self.assertEqual(h.trace[-1],("close",1,H))

    def test_control_rejects_claim_edited_address_close_missing(self):
        h,_,frame=self.capture()
        index=HEAD.size+STREAM.size+12
        b=bytearray(frame)
        struct.pack_into("<I",b,index,15)
        with self.assertRaises(ValueError):self.reference(h,bytes(b))

    def test_control_rejects_claim_changed_second_rom_read_or_actual_EOF(self):
        h,_,f=self.capture()
        events=HEAD.size+STREAM.size+DETAIL.size
        for index,value in ((events+16,6598),(events+20,6598),(events+36,1)):
            with self.subTest(index=index):
                b=bytearray(f); struct.pack_into("<I",b,index,value)
                with self.assertRaises(ValueError):self.reference(h,bytes(b))

    def test_control_rejects_unlisted_records(self):
        h,_,f=self.capture()
        b=bytearray(f); b[HEAD.size+2*ROW]=1
        with self.assertRaises(ValueError):self.reference(h,bytes(b))

    def test_control_rejects_different_full_source_after_same_prefix(self):
        h,_,f=self.capture()
        h.base["rom"]["sha256"]=HASH(ROM[:64]+b"changed")
        with self.assertRaises(ValueError):self.reference(h,f)

    def test_control_rejects_spoofed_completion_flag_on_failure(self):
        h,ok,f=self.capture(fault="size-high")
        self.assertEqual(ok,0)
        b=bytearray(f); struct.pack_into("<I",b,44,1)
        with self.assertRaises(ValueError):self.reference(h,bytes(b))

    def test_zero_nonce_or_wrong_member_count_never_calls_adapter(self):
        h=HostTransport()
        for hi,lo,count in ((0,0,0),(1,0,22)):
            out=(B*FRAME)()
            self.assertEqual(self.f(c.byref(h.api),None,hi,lo,None,count,(B*8192)(),out),0)
            self.assertFalse(any(out))
        self.assertFalse(h.trace)
