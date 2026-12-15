#!/usr/bin/env python3
"""Untruncated HOST_PERTURBATION watchpoint. No claim of live WinCE."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0
from tools.first_street_gate import digest, EUZ, SH4
from tools.s4_field_291 import VM, NODE, decode, independent_candidates, extract

BLOCK=1770
BLOCK_RAM=0x14000000
COPY_RAM=0x15000000
CONTROL=(189,21,0,2,236)


def intersects(a,count,b,n):
    if count<=0 or n<=0:raise ValueError("invalid access width")
    return a<b+n and b<a+count


def valid_access(e,ranges):
    if e["access"] not in ("READ","WRITE") or not any(
            intersects(e["addr"],e["size"],lo,hi-lo) for lo,hi,_ in ranges):
        raise ValueError("not a watched access")
    if e["size"] not in (1,2,4) and not (e.get("modeled_memcpy") and e["size"]==10):
        raise ValueError("unsupported memory width")


def run(source, module, baseline, manifest, out):
    if digest(source)!=EUZ:
        raise ValueError("unexpected EUZ")
    hashes=json.loads(manifest.read_text())["files"]
    if len(hashes)!=23 or any(Path(n).name!=n or digest(source.parent/n)!=rec["sha256"] or
        digest(baseline/n)!=rec["sha256"] for n,rec in hashes.items()):
        raise ValueError("OEM baseline mismatch")
    rom=extract(module)
    raw=mp0.raw_block(source,BLOCK)
    meta=mp0.block(source,BLOCK)
    s,c=zip(*struct.iter_unpack("<HH",raw[:44]))
    heads,_=decode(raw)
    s4=raw[s[4]:s[5]]
    vm=VM(rom)
    literal=struct.unpack_from("<I",rom,0x0304D938-vm.base)[0]
    copy_target=literal+0x02000000 if literal<vm.base else literal
    if copy_target!=0x02FF87CC:
        raise ValueError(f"unverified copy target {literal:x}")
    events=[]
    # Explicit alias ranges, each derived from the verified physical record index.
    watched=[]
    for n in CONTROL:
        off=n*10+4
        watched.extend(((BLOCK_RAM+s[4]+off,BLOCK_RAM+s[4]+off+2,f"raw:{n}"),
                        (COPY_RAM+off,COPY_RAM+off+2,f"copied:{n}")))
    def capture(phase,ranges):
        def add(e):
            pc=int(e["pc"],16)
            registers=e["registers_before"]
            ops=vm.ctx.disassemble(rom[pc-vm.base-4:pc-vm.base+8],pc-4).instructions
            context=[{"pc":hex(i.addr.offset),"op":i.mnem+" "+i.body} for i in ops]
            row=dict(e,number=len(events)+1,phase=phase,access=e["kind"],
                     classification="RECORD_COPY" if e.get("modeled_memcpy") else
                         "GRAPH_ADJACENCY_READ" if pc in (0x0301B344,0x0301B392) else "UNCLASSIFIED_ACCESS",
                     status="HOST_PERTURBATION",source_buffer=BLOCK_RAM,copy_buffer=COPY_RAM,
                     thread="NOT_AVAILABLE_NO_KERNEL",stack_pointer=registers["r15"],
                     procedure_return_register=registers["PR"],instruction_context=context,
                     old_value=e.get("before",e["value"]),new_value=e["value"],
                     raw_instruction=rom[pc-vm.base:pc-vm.base+2].hex())
            valid_access(row,ranges)
            events.append(row)
        return add
    vm.run(b"",entry=0x0304D848,allowed=(0x0304D848,0x0304D89C),
           abi={"r4":COPY_RAM,"r5":c[4],"r6":BLOCK_RAM+s[4]},
           setup=lambda machine:(machine.put(BLOCK_RAM,raw),machine.put(COPY_RAM,b"\xA5"*len(s4))),
           watch=watched,observer=capture("S4_COPY",watched),copy_target=literal,budget=20000)
    copied=bytes(vm.mem[COPY_RAM+i] for i in range(len(s4)))
    if copied!=s4 or len(events)!=2*len(CONTROL):
        raise ValueError("record copy model is not byte-exact")
    copy_steps=vm.steps
    controls={}
    for n in CONTROL:
        h=heads[n]; width=len(bytes.fromhex(h["raw_record"])); i=n*10
        region=[(COPY_RAM+i+4,COPY_RAM+i+6,f"copied:{n}")]
        row=copied[i:i+width]
        ram,trace=vm.run(row,abi={"r7":COPY_RAM+i},setup=lambda machine:machine.put(COPY_RAM,copied),
                         watch=region,observer=capture(f"ACTIVE_ADJACENCIES:{n}",region))
        expected=independent_candidates(row)
        actual=list(x[0]&0xfff for x in struct.iter_unpack("<I",ram[20:20+4*len(expected)]))
        stores=[int.from_bytes(ram[20+j*4:24+j*4],"little") for j in range(len(expected))]
        touched=[e for e in events if e["phase"]==f"ACTIVE_ADJACENCIES:{n}"]
        if expected!=actual or sorted(expected)!=h["oracle"] or bool(touched)!=(h["degree"]>=2):
            raise ValueError("independent S4 oracle mismatch")
        if any(e["classification"]!="GRAPH_ADJACENCY_READ" or e["size"]!=2 or
               e["value"]!=h["word"] for e in touched):
            raise ValueError("unexpected watchpoint access")
        controls[n]=dict(record=h,keys=actual,candidate_words=stores,watched_semantic_reads=len(touched),
                         steps=vm.steps,tail_gate_trace=[t for t in trace if t["pc"] in ("0x0301B338","0x0301B386")])
    out.mkdir(exist_ok=True)
    def emit(name,data):
        with (out/name).open("x",encoding="utf-8") as f:json.dump(data,f,indent=2);f.write("\n")
    with (out/"S4_WATCHPOINT_EVENTS.jsonl").open("x",encoding="utf-8") as f:
        for r in events:f.write(json.dumps(r,ensure_ascii=False)+"\n")
    emit("S4_CONTROL_NODES.json",controls)
    emit("S4_MEMORY_LIFECYCLE.json",dict(status="HOST_PERTURBATION",block=BLOCK,
         original_compressed_offset=meta["offset"],original_compressed_size=meta["compressed_size"],
         original_raw_sha256=meta["raw_sha256"],field_raw_offset=s[4]+189*10+4,
         compressed_byte_identity="No fixed byte offset for a field in a deflate stream.",
         native_ram_address=None,native_lifetime="UNKNOWN",
         host_phase_bases={"decompressed_block":BLOCK_RAM,"S4_copy":COPY_RAM},
         copied_table_sha256=hashlib.sha256(copied).hexdigest(),
         copy_dispatch_static="0x0304DCF2 context+0x2C, 0x0304DD02 call, 0x0304DD04 adds S4 offset",
         note="Block buffer initialized from independently inflated OEM; copy retained as a host snapshot, restored at the same emulated address for each direct ABI call. No native lifetime inference."))
    emit("S4_ACCESS_CLASSIFICATION.json",dict(mode="HOST_PERTURBATION",
         counts=dict(collections.Counter(e["classification"] for e in events)),
         node189_events=[e["number"] for e in events if any(z.endswith(":189") for z in e["provenance"])],
         truncation_count=0,watch_limit="None for the executed routines; excludes the WinCE scheduler and unexecuted code",
         unexecuted_classes=["BLOCK_DECOMPRESSION","MEMORY_INITIALIZATION","GENERIC_BLOCK_SCAN","INDEX_LOOKUP","SEMANTIC_CONSUMER"]))
    emit("S4_SH4_TRACE_EVIDENCE.json",dict(firmware_section_sha256=SH4,executed_copy_entry="0x0304D848",
         executed_builder="0x0301B2F8",copy_steps=copy_steps,memcpy_target=f"0x{copy_target:08X}",
         memcpy_semantics="Host modeled 10-byte transfer at verified OEM callsite; no claims about real memcpy load widths.",
         baseline_files=23,coverage_status="S4_ACCESS_COVERAGE_INCOMPLETE",
         active_adjacency="S4_ACTIVE_ADJACENCY_VERIFIED",other_native_read="NOT_OBSERVED_IN_THIS_SCOPE",
         native_scheduler=False,execution_scope="Only isolated routines; no OEM startup, address search or routing."))
    if digest(source)!=EUZ:
        raise ValueError("source changed")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("source","module","baseline","manifest","out"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    run(a.source,a.module,a.baseline,a.manifest,a.out)
