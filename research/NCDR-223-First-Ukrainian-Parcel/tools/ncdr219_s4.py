#!/usr/bin/env python3
"""Pinned static slice and concrete execution of 030688E8's primary inner loop."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0
from tools.first_street_gate import digest,EUZ,SH4
from tools.s4_field_291 import VM,OUT,STACK,decode,independent_candidates

RAW="989a366dc1d53aeaeccfa50941ede1dcc0fe5368fb7dc83293867d8d0733d6dc"
BASE=0x02FD1000
CTX=0x16000000
S4=0x15000000
S5=0x15100000
CONTROLS=(189,21,0,2,236)

def fixed_inputs(src,module):
    rom_path=module/"modules/NavigationRem.dll/section_0.bin"
    if digest(src)!=EUZ or digest(rom_path)!=SH4:
        raise ValueError("unexpected source/ROM")
    raw=mp0.raw_block(src,1770)
    if hashlib.sha256(raw).hexdigest()!=RAW:
        raise ValueError("unexpected block")
    return raw,rom_path.read_bytes(),rom_path.parent/"reachable.jsonl.gz"

def static(rom,index,vm):
    pins={0x030688E8:(0x03068976,0x03068978,0x0306897E,0x03068994,0x030689D2,0x030689E6,
                     0x030689EC,0x030689EE,0x030689F2,0x03068A02,0x03068A24,0x03068A30,
                     0x03068AA0,0x03068AAE,0x03068B66,0x03068B8A,0x03068B92,0x03068BB0),
          0x030687A8:(0x030687DA,0x030687E6,0x0306882C),
          0x0304D994:(0x0304D9CE,0x0304D9DC,0x0304D9EA,0x0304DA00,0x0304DA08),
          0x03000710:(0x03000744,0x0300074A,0x0300074C,0x0300075C),
          0x02FFFB2C:(0x02FFFB2C,0x02FFFB30,0x02FFFB34,0x02FFFB38),
          0x0300023C:(0x0300025C,0x03000268,0x03000274,0x03000282),
          0x03019CE4:(0x03019D22,0x03019D3C),
          0x0301983C:(0x030199A8,0x030199B6)}
    rows=[];refs=[];litrefs=[]
    with gzip.open(index,"rt") as f:
        for line in f:
            x=json.loads(line)
            pc=x['va']; instructions={i["va"]:i for i in x["instructions"]}
            for q in pins.get(pc,()):
                b=rom[q-BASE:q-BASE+2]; asm=vm.ctx.disassemble(b,q,max_instructions=1).instructions[0]
                saved=instructions[q]
                if b.hex()!=saved["bytes"].lower() or asm.mnem.lower()!=saved["mnem"].lower() or asm.body.strip().lower()!=saved["body"].strip().lower():
                    raise ValueError(f"ROM static pin mismatch {q:#x}")
                rows.append(dict(function=hex(pc),pc=hex(q),raw=b.hex(),assembly=asm.mnem+" "+asm.body))
            for ref in x.get("calls",[]):
                if ref.get("target")==0x030688E8:
                    q=ref["va"];ref=dict(ref)
                    ref["entry"]=hex(pc);ref["bytes"]=rom[q-BASE:q-BASE+2].hex()
                    # Independently resolve the displacement for a direct BSR.
                    w=int.from_bytes(bytes.fromhex(ref["bytes"]),"little")
                    d=w&0xfff; d=d-4096 if d&2048 else d
                    ref["branch_word_resolves"]=w>>12==0xb and q+4+2*d==0x030688E8
                    delay=int.from_bytes(rom[q+2-BASE:q+4-BASE],"little")
                    ref["delay_slot_sets_r7_mode"]=delay&255 if delay>>8==0xE7 else None
                    refs.append(ref)
            for ref in x.get("literals",[]):
                if ref.get("normalized")==0x030688E8:
                    litrefs.append(dict(source_function=hex(pc),**ref))
    if len(rows)!=sum(map(len,pins.values())):raise ValueError("missing static pin")
    return rows,refs,litrefs

def inline_loop(raw,rom):
    s,c=zip(*struct.iter_unpack("<HH",raw[:44]))
    heads,_=decode(raw)
    nodes=raw[s[4]:s[5]]
    edges=raw[s[5]:s[6]]
    # OEM S5 14 -> 16 byte lane layout, already verified in NCDR-217.
    edges_ram=b"".join(edges[i:i+10]+b"\x00\x00"+edges[i+10:i+14] for i in range(0,len(edges),14))
    cases=[]; trace=[]
    for n in CONTROLS:
        vm=VM(rom)
        record=heads[n]
        base=S4+10*n
        tapped=[]
        def setup(v):
            v.put(S4,nodes)
            v.put(S5,edges_ram)
            context=bytearray(0x3c)
            struct.pack_into("<I",context,0x2c,S4)
            struct.pack_into("<II",context,0x34,S5,c[5])
            v.put(CTX,context)
            v.put(STACK+0x14,struct.pack("<I",CTX))
            v.put(STACK+0x1c,struct.pack("<I",n))
        ram,_=vm.run(b"",entry=0x03068970,allowed=(0x03068970,0x03068A36),
            allowed_extra=((0x0306886C,0x030688C4),),stop_at=0x03068A38,
            abi={"r8":OUT},setup=setup,
            watch=[(base,base+len(bytes.fromhex(record["raw_record"])),"original_S4"),
                   (S5,S5+len(edges_ram),"original_S5_RAM_projection")],
            observer=tapped.append,output_size=52*8,budget=2500)
        keys=independent_candidates(bytes.fromhex(record["raw_record"]))
        got=[struct.unpack_from("<I",ram,52*i)[0]&0xfff for i in range(len(keys))]
        reads=[x for x in tapped if x["pc"]=="0x030689EC" and x["kind"]=="READ"]
        expected=[base+(2 if record["degree"]<=4 else 4)+2*i for i in range(len(keys))]
        if got!=keys or sorted(got)!=record["oracle"] or [x["addr"] for x in reads]!=expected or any(x["size"]!=2 for x in reads):
            raise ValueError("independent OEM edge/address mismatch")
        s5_reads=[x for x in tapped if "original_S5_RAM_projection" in x["provenance"] and x["kind"]=="READ"]
        if {int((x["addr"]-S5)//16) for x in s5_reads}!=set(got):
            raise ValueError("selection did not reach selected S5 records")
        for x in tapped:
            pc=int(x["pc"],16); u=vm.ctx.disassemble(rom[pc-BASE:pc-BASE+2],pc,max_instructions=1).instructions[0]
            trace.append(dict(x,node=n,sequence=len(trace)+1,instruction=u.mnem+" "+u.body,raw=rom[pc-BASE:pc-BASE+2].hex(),
                field_overlap=x["addr"]<base+6 and base+4<x["addr"]+x["size"],mode="HOST_PERTURBATION"))
        cases.append(dict(node=n,degree=record["degree"],keys=got,value_at_plus4=record["word"],
                          plus4_read=any(x["addr"]<=base+4<x["addr"]+x["size"] for x in tapped),OEM_S5_reads=len(s5_reads),
                          steps=vm.steps))
    return cases,trace

def mapping_validate(old,new,index_map,terminal):
    counts=len(old)
    if len(index_map)!=counts or len(new)!=counts+1 or index_map!=[i+(i>=terminal) for i in range(counts)]:
        raise ValueError("incomplete or wrong S0/S4 index map")
    if new[terminal] is not None:
        raise ValueError("unverified serialized S4 terminal")
    if any(new[j]!=old[i] for i,j in enumerate(index_map)):
        raise ValueError("physical S4 row moved incorrectly")
    return True

def mapping(raw,archived):
    s,c=zip(*struct.iter_unpack("<HH",raw[:44])); heads,edges=decode(raw)
    old=[raw[s[4]+10*i:s[4]+10*i+10].hex() for i in range(c[4])]
    k=archived["insertion"]; remap=archived["full_mapping"]
    if c[0]!=515 or c[4]!=515 or any(not h["oracle_match"] for h in heads.values()):
        raise ValueError("S4 original mapping not verified")
    rows=old[:k]+[None]+old[k:]
    mapping_validate(old,rows,remap,k)
    packed=edges[314]; sides=[v for i,v in enumerate(packed[3:5]) if not packed[0]&(0x1000<<i)]
    if 189 not in sides or heads[189]["adj"]!=[314]:raise ValueError("original anchor differs")
    cont={i+1:i for i,h in heads.items() if h["degree"]>=5}
    return dict(positions_after=516,physical_rows_retained=515,verified_OEM_context_formula="S4_RAM_base + 10 * S0_index",
        independent_address_pins=["0x0301983C -> 0x030199B6","0x030688E8 -> 0x03068976/0x0306897E"],
        positions=[dict(old=i,new=j,owner_old=cont.get(i,i),owner_new=remap[cont.get(i,i)],kind="continuation" if i in cont else "head")
                   for i,j in enumerate(remap)],new_terminal={"s0":k,"s4":"UNSERIALIZED_RESCAN_REQUIRED"},
        original_node189_moves_to=remap[189],edge314_primary_sides_before=sides,edge314_primary_sides_model=[remap[i] for i in sides],
        rationale="One physical S4 slot per S0 position via actual OEM indexed address consumers. A new physical slot is needed by that dense model, but no bytes for it were established.")

def write(p,data):p.write_text(json.dumps(data,indent=2,ensure_ascii=False)+"\n")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("source","module","previous","out"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,rom,index=fixed_inputs(a.source,a.module)
    pins,calls,lit=static(rom,index,VM(rom))
    cases,trace=inline_loop(raw,rom)
    previous=json.loads((a.previous/"S0_INDEX_REMAP.json").read_text())
    a.out.mkdir(parents=True,exist_ok=True)
    write(a.out/"S4_CONSUMERS.json",dict(status="S4_ACCESS_COVERAGE_INCOMPLETE",firmware_sha256=SH4,
         mode="HOST_PERTURBATION",execution="inner loop 0x03068970..0x03068A38 plus actual S5 accessor 0x0306886C",
         not_executed=["0x030688E8 prologue and real resource/scheduler acquisition",
                       "0x03068930 resolves to 0x0300D19C resource-context call; return and runtime provenance not proven", "alternate post-loop branches after 0x03068A38",
                       "target error callbacks", "all unresolved indirect callers and native code outside slice"],
         pointer="real block bytes in host memory; context+0x2c mapped only in fixture, not WinCE",
         prologue_resource_literal={"site":"0x03068930","pool":"0x03068A74",
             "raw_link_value":hex(struct.unpack_from("<I",rom,0x03068A74-BASE)[0]),"expected_runtime":"0x0300D19C"},
         selector="degree low nibble clamped at 8; i<degree; offset=2+2*i if <=4 else 4+2*i",
         pins=pins,direct_calls_from_reachable_index=calls,literal_candidates_from_index=lit,results=cases,
         node189_plus4_read_live="UNKNOWN",node189_plus4_read_tested_branch=False))
    with (a.out/"S4_INLINE_EVENTS.jsonl").open("w") as f:
        for x in trace:f.write(json.dumps(x)+"\n")
    write(a.out/"S0_S4_MAPPING_VALIDATOR.json",mapping(raw,previous))
