"""Independent private capture preparation. Does not authenticate a native session."""
from argparse import ArgumentParser
from hashlib import file_digest
from pathlib import Path
import ctypes as c
import json
import os
import struct
import subprocess

from provider_binary_018 import BASE17, regular, require, sha

SOURCE = "547528c95e64c20dfa476c67885ebeb052ff5c127974854b9d1712dbf58a18e3"
REL = "research/omega-native-open-blocker-001/omega_absolute_017/provider"
ROM_PACKET = "4495eea7860fad9e029a87e3b94ca424d39f25bd344c0bdbc91de17a94509b86"
HEAD = struct.Struct("<10I")
RECORD = struct.Struct("<9I32s32s")
COMPLETE = 1
SIZE = HEAD.size+25*RECORD.size
READ = c.CFUNCTYPE(c.c_int,c.c_void_p,c.POINTER(c.c_ubyte),c.c_uint32,c.POINTER(c.c_uint32),c.POINTER(c.c_uint32))


class Record(c.Structure):
    _fields_ = [(i, c.c_uint32) for i in
                ("generation", "handle", "declared", "consumed", "reads", "first", "eof", "status", "error")] + [
                    ("prefix", c.c_ubyte*32), ("digest", c.c_ubyte*32)]


def oracle(repo):
    sha17=subprocess.run(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],check=True,
                         capture_output=True,text=True).stdout.strip()
    require(sha17==BASE17,"wrong immutable 017 source")
    raw=regular(repo/REL/"PROVIDER-SOURCE-PLAN-017.json",100000)
    require(sha(raw)==SOURCE, "foreign 017 source reference")
    return json.loads(raw)


def verify_generated_table(base):
    files=base["media"]["physical_db_members"]
    text="/* Names and lengths only; exact immutable OMEGA 017 source reference. */\n"
    text+='static const struct member db[23] = {\n'
    for n,f in sorted(files.items()):
        text += '    { L"\\\\DB\\\\%s", %sU },\n' % (n,f["bytes"])
    require(len(files)==23 and sum(f["bytes"] for f in files.values())==263696013 and
            Path(__file__).with_name("provider_db_018.h").read_bytes()==(text+"};\n").encode(),
            "actual application table differs from pinned source list")


def collect(base, libpath, iso, packet):
    """Exercise the very same compiled stream core on original *offline* bytes."""
    verify_generated_table(base)
    lib=c.CDLL(str(libpath.resolve())) # own newly built local host test library only
    lib.p18_stream.argtypes=[READ,c.c_void_p,c.c_uint32,c.c_uint32,c.c_uint32,c.POINTER(c.c_ubyte),c.POINTER(Record)]
    lib.p18_stream.restype=c.c_int
    buf=(c.c_ubyte*8192)()
    require(c.sizeof(Record)==RECORD.size==100, "host ABI mismatch")

    def item(source, extent, spec, first=0):
        used=0
        history=[]
        @READ
        def read(_unused, out, cap, n, err):
            nonlocal used
            try:
                raw=os.pread(source.fileno(),min(cap,spec["bytes"]-used),extent+used)
                if raw:
                    c.memmove(out,raw,len(raw))
                n[0]=len(raw); err[0]=0
                history.append([cap,len(raw)])
                used+=len(raw)
                return 1
            except OSError as e:
                err[0]=e.errno;n[0]=0
                return 0
        rec=Record()
        require(lib.p18_stream(read,None,spec["bytes"],spec["bytes"],first,buf,c.byref(rec))==1
                and rec.status==COMPLETE and rec.eof==1 and rec.consumed==spec["bytes"]==used
                and bytes(rec.digest).hex()==spec["sha256"],"compiled stream differs from pinned offline bytes")
        row={"bytes":used,"sha256":bytes(rec.digest).hex(),"first_read":rec.first,"requests_including_eof":rec.reads}
        if first:
            require(history==[[64,64],[6599,6599],[1,0]] and
                    bytes(rec.prefix).hex()==spec["probe_windows"][0]["sha256"],"non-consecutive ROM control")
            row["consecutive_read_sizes"]=history
            row["prefix_sha256"]=bytes(rec.prefix).hex()
        return row

    with packet.open("rb") as f:
        require(file_digest(f,"sha256").hexdigest()==ROM_PACKET,"wrong pinned private ROM packet")
        # Each invocation gets its own cursor at the exact same offline object start.
        rom=[item(f,0,base["rom"],64),item(f,0,base["rom"],64)]
    with iso.open("rb") as f:
        require(file_digest(f,"sha256").hexdigest()==base["media"]["iso_sha256"],"wrong exact BeNeLux ISO")
        db={n:item(f,m["start_lba"]*2048,m) for n,m in sorted(base["media"]["physical_db_members"].items())}
    return {"base":BASE17,"schema":"omega018.own-source-stream-control.v1",
            "app_stream_c_executed":True,"scope":"host/offline; EOF is from input extent, not OEM",
            "rom":rom,"db":db,"db_files":len(db),"db_bytes":sum(row["bytes"] for row in db.values()),
            "session_is_live_oem":False,"w32a":False,"data_manager":False,"release":"BLOCKER 001 / NO_GO",
            "new_gates_promoted":[]}


def reconcile(raw, base):
    """Check payload hashes only; no observer provenance is inferred from a record."""
    require(len(raw)==SIZE, "unexpected application frame size")
    magic, n, hi, lo, optical, count, err, missing, done, good=HEAD.unpack_from(raw)
    require(magic==0x38314650 and n==SIZE and (hi or lo) and optical in (0,1)
            and done==1 and 1<=count<=25 and good in (0,1), "bad application frame header")
    require(not any(raw[HEAD.size+RECORD.size*count:]), "undeclared application rows")
    expected=[("ROM#1",base["rom"]),("ROM#2",base["rom"])]
    if optical:
        expected+=sorted(base["media"]["physical_db_members"].items())
    require(count<=len(expected), "wrong reported scope")
    if not good:
        return {"application_reported_complete":False,"observed_files_before_stop":count,
                "payload_sha256":sha(raw),"release":"BLOCKER 001 / NO_GO","new_gates_promoted":[]}
    require(count==len(expected) and missing==1 and err in (2,3), "incomplete successful application report")
    for i,(role,s) in enumerate(expected,1):
        g,h,declared,consumed,reads,first,eof,status,error,prefix,digest=RECORD.unpack_from(raw,HEAD.size+RECORD.size*(i-1))
        require(g==i and 0<h<0xffffffff and declared==consumed==s["bytes"] and status==COMPLETE and not error
                and eof==1 and reads>=2 and bytes(digest).hex()==s["sha256"],"application file report mismatch: "+role)
        if i<=2:
            require(reads==3 and first==64 and prefix.hex()==s["probe_windows"][0]["sha256"],"inconsistent two-read ROM claim")
        else:
            require(0<first<=min(8192,declared) and reads>=(declared+8191)//8192+1,"inconsistent CD read lengths")
    return {"scope":"self-reported application hashes only; exact producer and OEM state independently unverified",
            "application_reported_complete":True,"matched_rom_digests":2,"matched_db_digests":23 if optical else 0,
            "payload_sha256":sha(raw),"release":"BLOCKER 001 / NO_GO","new_gates_promoted":[]}


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    sp=p.add_subparsers(dest="command",required=True)
    host=sp.add_parser("control")
    for opt in ("own-host-lib","iso","rom-packet"):
        host.add_argument("--"+opt,type=Path,required=True)
    frame=sp.add_parser("reconcile")
    frame.add_argument("--application-frame",type=Path,required=True)
    a=p.parse_args()
    try:
        base=oracle(a.repo)
        if a.command=="control":
            result=collect(base,a.own_host_lib,a.iso,a.rom_packet)
        else:
            result=reconcile(regular(a.application_frame,SIZE),base)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as ex:
        p.exit(2,"Evidence held: "+str(ex)+"\n")
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
