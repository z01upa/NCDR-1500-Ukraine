#!/usr/bin/env python3
"""Regenerate scoped static provenance anchored to the recovered OEM sections."""
import argparse,json,struct,shutil,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.s4_field_291 import extract
from tools.PARCEL_PROVENANCE_VALIDATOR import file_sha,sha
import pypcode

BASE=0x02FD1000
EDGES=[
 (0x03019A9C,0x03019AAE,0x0301A818,0x03019AA8,"Obtain resource-descriptor array; copied as 36-byte rows into 28-byte registry rows"),
 (0x0301983C,0x03019900,0x0301A894,0x030198F4,"Resolve a registry candidate's parcel catalogue"),
 (0x0301A894,0x0301A9A6,0x0301AF4C,None,"Kind-index 2 under guard: read interleaved parcel catalogue"),
 (0x0301AF4C,0x0301AFB4,0x0301E4BC,0x0301AFAC,"Read n*24 bytes in bounded chunks starting at resource+0x72"),
 (0x0301AF4C,0x0301AFEC,0x0304D588,0x0301AFE8,"Convert bbox16 half of interleaved row when requested"),
 (0x0301AF4C,0x0301B000,0x0304D640,0x0301AFFC,"Convert extent8 half of interleaved row when requested"),
 (0x0301983C,0x0301992C,0x03019BC4,None,"Query the candidate catalogue by coordinate"),
 (0x03019BC4,0x03019BF0,0x030204E8,0x03019BD8,"Initialize tree with input coordinate and three callbacks"),
 (0x030204E8,0x03020540,0x030201BC,None,"Enter point search"),
 (0x0301983C,0x03019970,0x0300D19C,0x0301996C,"Pack candidate ID at bits 28..31, ordinal at bits 12..27; pass kind and output pointer"),
 (0x0300D19C,0x0300D2B4,0x0300DACC,None,"Cache-miss path after range and directory checks"),
 (0x0300DACC,0x0300DB5A,0x0301E290,0x0300DB50,"Mode-2 branch extent8 crosses into resource I/O; r4 resource code, r5 mapped selector, r6 buffer, r7 packed size; stack +0x10 raw size, +0x14 offset"),
 (0x0301E290,0x0301E382,0x0301E4BC,None,"Read direct if sizes equal; alternate below"),
 (0x0301E290,0x0301E394,0x0301E4BC,None,"Read packed bytes to intermediate buffer if sizes differ"),
 (0x0301E290,0x0301E3A6,0x03053ED0,0x0301E39E,"Packed branch: r4 final buffer, r5 expected destination length, r6 packed scratch, r7 source length"),
 (0x0300DACC,0x0300DBC2,0x0304D6B4,0x0300DBBE,"Copy 46-byte block directory out of caller buffer"),
 (0x0300DACC,0x0300DC22,0x0304DBE8,0x0300DC18,"Dispatch block sections from read buffer"),
 (0x0304DBE8,0x0304DC8E,0x0304D6F0,None,"Decode S0 from block base plus section offset"),
 (0x0306D2B6,0x0306D2C4,0x030718AC,0x0306D2B6,"Route entry caller fragment; not region-selection link"),
 (0x030718AC,0x03071960,0x03098AE8,0x03071958,"Routing search call, not parcel I/O"),
 (0x03015E28,0x03015E52,0x03054EC0,0x03015E50,"Pass literal zone.cfg pathname string to resource loader"),
]
def main():
    p=argparse.ArgumentParser()
    for n in ("module-root","source","out","baseline"):p.add_argument("--"+n,required=True,type=Path)
    a=p.parse_args()
    r=extract(a.module_root)
    def data(pc,n):return r[pc-BASE:pc-BASE+n]
    def u(pc,n):return int.from_bytes(data(pc,n),"little")
    def hx(x):return f"0x{x:08X}"
    ctx=pypcode.Context("SuperH4:LE:32:default")
    def ins(pc):
        i=ctx.disassemble(data(pc,4),base_address=pc,max_instructions=1).instructions[0]
        return dict(pc=hx(pc),bytes=data(pc,2).hex(),instruction=f"{i.mnem} {i.body}".rstrip())
    entries=[]
    for caller,pc,target,load,role in EDGES:
        edge=dict(caller=hx(caller),target=hx(target),call=ins(pc),delay_slot=ins(pc+2),role=role,status="STATIC_VERIFIED")
        w=u(pc,2)
        if load is None:
            if w>>12!=11 or pc+4+2*((w&2047)-(w&2048))!=target:raise ValueError("wrong BSR")
        else:
            l=u(load,2); lit=((load+4)&~3)+4*(l&255)
            if l>>12!=13 or w&0xf0ff!=0x400b or (w>>8)&15!=(l>>8)&15 or u(lit,4)+0x02000000!=target:
                raise ValueError("wrong literal JSR")
            edge.update(literal_load=ins(load),literal_address=hx(lit),link_va=hx(u(lit,4)))
        entries.append(edge)
    s=a.module_root/"modules/NavigationRem.dll/section_1.bin"
    textdata=s.read_bytes()
    if sha(textdata)!="87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751":
        raise ValueError("unexpected module data")
    literal=0x010BFD7C
    if textdata[literal-0x010B4000:literal-0x010B4000+9]!=b"zone.cfg\0" or u(0x030160D8,4)!=literal:
        raise ValueError("ZONE path mismatch")
    audit={}
    for name,m in json.loads(a.baseline.read_text())["files"].items():
        f=a.source.parent/name
        audit[name]=dict(sha256=file_sha(f),bytes=f.stat().st_size)
        if audit[name]!=m:raise ValueError(f"original changed: {name}")
    def put(name,thing):(a.out/name).write_text(json.dumps(thing,indent=2,ensure_ascii=False)+"\n")
    pcs=(0x03019898,0x030198B4,0x030198BC,0x030198C4,0x030198CA,0x030198D4,
         0x03019954,0x03019956,0x0301995C,0x03019964,0x03019966,0x03019B8C,0x03019B94,
         0x03019B9C,0x03019BA4,0x03019C18,0x030201E6,0x030201EA,0x0301AF7E,0x0301AF82,
         0x0301AFFA,0x0301B008,0x0300DB3E,0x0300DB48,0x0300DB4C,0x0300DB56,0x0301E2CA,
         0x0301E2E2,0x0301E370,0x0301E372,0x0304DC8C,0x03015E34)
    put("OEM_REGION_SELECTOR_CALL_GRAPH.json",dict(module="NavigationRem.dll",code_sha256=sha(r),edges=entries,
        instruction_landmarks=[ins(i) for i in pcs],
        limits=["static calls do not prove traversed branches","cached registry path vs directory lookup are distinct",
                "exact GPS caller, initialized registry and resource resolver not reproduced",
                "routine heading for 0x0306D2B6 is an observed caller fragment only"]))
    put("OEM_FILE_RESOURCE_PROVENANCE.json",dict(status="BLOCKED_NATIVE_BOOT",
        original_file_manifest=audit, Zone_CFG=dict(loader="0x03015E28",string_va=hx(literal),
           scope="OEM accesses named companion; no evidence it is the coordinate coverage registry"),
        disk_header_count_and_bounds="MP0 count at 86 and 112, geographic envelope at 94; independent read",
        disk_catalog="0x72 + 24*i, 16-byte signed LE bbox + 8-byte LE u32 offset/u16 raw/u16 packed",
        runtime_directory="indexed bbox16 and extent8 tables; direct converters run, assembly static",
        runtime_registry={"source":"0x03019A9C obtains descriptors via 0x0301A818; initialized values not available",
                          "cache":"candidate rows 28B at linked 0x010DD9E8 and parallel cached bounds/ordinal at 0x010DDAC8, stride24",
                          "filter":"0x03019898 reads byte +0x18 before considering cached bbox or obtaining fd-independent directory",
                          "catalogue_slots":"resource table 0x01136EC0 + 180*kindIndex + 36*selector (linked address)"},
        genuine_file_handle="UNKNOWN; 0x0301E290 loads service object at linked 0x01150604 and token at 0x01150620; virtual method targets and live resource binding not observed",
        sidecars="FEA/RT not shown necessary or irrelevant for the full OEM path",
        module_data_sha256=sha(textdata),tool_availability={k:shutil.which(k) for k in ("qemu-system-sh4","qemu-sh4","gdb","lldb")},
        minimal_missing="One valid initialized OEM registry entry and file-service binding for original EUZ, with enough runtime trace to capture the same real request through 0x0301E290 into 0x0304DBE8.",
        no_originals_written=True))
if __name__=="__main__":main()
