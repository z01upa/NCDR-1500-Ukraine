#!/usr/bin/env python3
"""Export hash-pinned SH4 cross-references and field-level provenance."""
import argparse,json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pypcode
from tools.s4_field_291 import extract
from tools.PARCEL_PROVENANCE_VALIDATOR import sha

BASE=0x02fd1000
CALLS=[
 (0x02ffb66a,0x0301aa28,0x02ffb668,"init uses list length returned by 0x03017A20"),
 (0x0301aa42,0x0301ac38,None,"enumerates configured resource indexes before coordinate queries"),
 (0x0301ac4a,0x03058598,0x0301ac48,"look up configured bitmask and derive resource count"),
 (0x0301acb4,0x0301ad7c,None,"load per-selector header except special slot zero"),
 (0x0301ad04,0x0301ad7c,None,"load kind-index 2 header"),
 (0x0301adc4,0x0301e4bc,0x0301adbc,"file service reads 20 bytes at resource-relative 94"),
 (0x0301ade6,0x0304d4e0,0x0301add8,"parse 20-byte resource header tail into a 36-byte descriptor"),
 (0x03019916,0x03019b48,None,"create root window for selected descriptor"),
 (0x03019b6a,0x0301a818,0x03019b64,"obtain descriptor base and count"),
 (0x0301992c,0x03019bc4,None,"pass pointer to generated root window to search"),
 (0x03019bf0,0x030204e8,0x03019bd8,"run search with point and callbacks"),
 (0x03020540,0x030201bc,None,"begin recursive spatial search"),
 (0x03020308,0x030201bc,None,"recurse using one split child"),
 (0x03020314,0x030201bc,None,"recurse using the other split child"),
 (0x03019970,0x0300d19c,0x0301996c,"lookup/cache path after physical ordinal is available"),
]
FIELDS=[
 (94,0x10,0x0c,"xmin",0x0304d500,0x03019b8c,0x03019b8e),
 (98,0x14,0x1c,"ymin",0x0304d522,0x03019b94,0x03019b96),
 (102,0x18,0x00,"xmax",0x0304d544,0x03019b9c,0x03019b9e),
 (106,0x1c,0x10,"ymax",0x0304d566,0x03019ba4,0x03019ba6),
]
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--module-root",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    rom=extract(a.module_root)
    cpu=pypcode.Context("SuperH4:LE:32:default")
    def data(pc,n):return rom[pc-BASE:pc-BASE+n]
    def u(pc,n):return int.from_bytes(data(pc,n),"little")
    def hx(pc):return f"0x{pc:08X}"
    def ins(pc):
        i=cpu.disassemble(data(pc,4),base_address=pc,max_instructions=1).instructions[0]
        return dict(pc=hx(pc),bytes=data(pc,2).hex(),disassembly=f"{i.mnem} {i.body}".rstrip())
    out=[]
    for pc,target,load,purpose in CALLS:
        w=u(pc,2)
        if load is None:
            assert w>>12==11 and pc+4+2*((w&2047)-(w&2048))==target
        else:
            l=u(load,2); lit=((load+4)&~3)+4*(l&255)
            assert l>>12==13 and w&0xf0ff==0x400b and (w>>8)&15==(l>>8)&15 and u(lit,4)==target-0x02000000
        out.append(dict(call=ins(pc),delay_slot=ins(pc+2),target=hx(target),purpose=purpose))
    fields=[dict(field=name,offset_in_resource=src,descriptor_offset=desc,root_window_offset=win,
         store_descriptor=ins(to_desc),load_descriptor=ins(fr_desc),store_window=ins(to_win))
         for src,desc,win,name,to_desc,fr_desc,to_win in FIELDS]
    def put(name,value):(a.out/name).write_text(json.dumps(value,indent=2)+"\n")
    put("OEM_ROOT_INITIALIZER_CALL_GRAPH.json",dict(module="NavigationRem.dll",section_sha256=sha(rom),
       status="STATIC_VERIFIED",calls=out,data_flow=fields,
       branch_instructions=[ins(pc) for pc in (
           0x0301ADBE,0x0301ADC2,0x0301ADC6,0x0301AD44,0x03019BAA,
           0x030201E4,0x030201E6,0x030201E8,0x030201EA,0x030201F0,0x03020202,0x0302020A,
           0x03019C6A,0x03019C76,0x03019C78,0x03019C7A,0x03019C8E,0x03019C18)],
       input_provenance="Selected resource via OEM file service, mapped to real MP0 byte slice independently in host replay",
       early_active_selection="0x03017A20 reads configured count from linked 0x01137668; 0x03017A28 consults per-slot +0x110 bitmask"))
    put("REGION_REGISTRATION_DEPENDENCIES.json",dict(
       write_mp0=False,status="PARTIAL_NO_LIVE_BINDING",
       proven=[dict(object="Selected MP0 resource header",byte_range=[94,113],role="Little-endian (xmin,ymin,xmax,ymax), two subsequent LE16 fields; low byte at 110 goes to descriptor+0x20 and count at 112 to +0x04"),
               dict(object="36-byte active map descriptor",role="copy from selected resource header; no on-the-fly scan or union of block rectangles in verified initializer"),
               dict(object="32-byte root search window",role="stock initializer accepts range through 35.0462 E with read-only host input; source values at offsets 0,12,16,28 plus four constants"),
               dict(object="Physical parcel directory",role="must contain actual matching rectangle reachable in OEM traversal, in correct tree order; candidate emits its physical ordinal only on bbox match"),
               dict(object="File extent table and payload",role="same physical index must link to valid extent and compressed stream as proven for EUZ 1770 in NCDR-221")],
       not_proven=["A real Dnipro resource exists or has been registered", "exact config resource ID to real filename binding and all required companion files",
                   "whether RT or FEA are needed elsewhere; they are not inputs consumed by this root initializer",
                   "authorization of new parcel tree serialization/order or full inter-block routing"],
       next="Trace active-config record to actual resource file binding, or reproduce the directory-generation ordering independently using unchanged original catalogues. Only then model a genuine Dnipro block and matching extent/payload."))
if __name__=="__main__":main()
