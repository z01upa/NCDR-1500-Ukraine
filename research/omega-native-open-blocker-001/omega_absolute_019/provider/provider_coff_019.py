"""Independently classify the actual benign SH-COFF assembler control object."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

PIN = "815d9a14cbbb3b81843f7566222c87fb22e7255d"
TAG = "d44662f7351c9b4bfe42ccbf0b673a9f2e7b51ae"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def classify(buf):
    need(20 <= len(buf) <= 4096 and not buf.startswith((b"MZ",b"\x7fELF")),
         "not the authored bounded SH COFF control")
    mach, nsec, stamp, sym, nsyms, nopt, flags = struct.unpack_from("<HHIIIHH",buf)
    need(mach == 0x0550 and nsec == 3 and not stamp and not nopt and
         0 < nsyms <= 16 and sym+18*nsyms+4 <= len(buf),
         "unexpected authentic SH relocatable header")
    need(struct.unpack_from("<I",buf,sym+18*nsyms)[0] == len(buf)-(sym+18*nsyms),
         "stripped or out-of-range COFF string table")
    sections=[]
    for i in range(nsec):
        name,paddr,vaddr,size,off,rel,line,nrel,nline,sflags = struct.unpack_from(
             "<8sIIIIIIHHI",buf,20+40*i)
        title=name.rstrip(b"\0").decode("ascii")
        need(paddr == vaddr == rel == line == nrel == nline == 0,
             "unwanted linked-advertised address or relocation in own leaf")
        if title==".text":
            need(6 <= size <= 64 and off>=20+40*nsec and off+size<=sym,
                 "unexpected authored leaf extent")
            need(buf[off:off+6] == bytes.fromhex("11e00b000900") and
                 all(buf[j:j+2] == b"\x09\x00" for j in range(off+6,off+size,2)),
                 "ordinary authored leaf instruction or padding changed")
        else:
            need(title in (".data",".bss") and size==off==0,"unexpected extra content")
        sections.append({"name":title,"bytes":size,"characteristics":sflags})
    need([x["name"] for x in sections] == [".text",".data",".bss"],
         "unexpected section order in actual tool output")
    return {"schema":"omega019.actual-stock-gnu-sh-coff-control.v1",
            "release":"BLOCKER 001 / NO_GO","scope":"authored no-import object, not application or ROM",
            "tool_source":{"commit":PIN,"tag_object":TAG,"release":"GNU Binutils 2.44",
                           "configured_target":"sh-unknown-pe","assembler_isa":"sh4-nofpu"},
            "formats":{"bfd":"pe-shl","relocatable_coff":True,"little_endian":True,
                       "coff_magic":"0x0550","dos_header":False,"optional_header_bytes":nopt,
                       "windows_ce_pe_application":False,"ordinary_sdk_available":False,
                       "target_executable_emitted":False},
            "artifact":{"bytes":len(buf),"sha256":sha256(buf).hexdigest(),
                        "coff_sections":sections,"coff_header_flags":flags,"symbols":nsyms},
            "program_executed":False,"native_w32a":False,"new_gates_promoted":[]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("object",type=Path)
    a=p.parse_args()
    try:
        need(a.object.is_file() and not a.object.is_symlink(),"need a regular control object")
        with a.object.open("rb") as f:
            raw=f.read(4097)
        print(json.dumps(classify(raw),sort_keys=True,indent=2))
    except (OSError,ValueError) as e:
        p.exit(2,"Control held: "+str(e)+"\n")


if __name__ == "__main__":
    main()
