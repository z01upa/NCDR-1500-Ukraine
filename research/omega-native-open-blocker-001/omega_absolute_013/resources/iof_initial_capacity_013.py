#!/usr/bin/env python3
"""Bounded stock IOF reader-to-allocation-argument experiment; original media only."""
from __future__ import annotations

from argparse import ArgumentParser
from pathlib import Path
import struct

from s8_author_013 import BASE, digest, load_layout, need

IOF_SHA = "2b1bfde85afd2140071e0802c47538e3aa1551a161cca444d8e9d79fa8efcd1b"
RD_SHA = "b29a7781ce0989b3beab49c2801010f83ba0b61b210937b9d911cc57556cc828"
WITNESSES = {
    0: (2,32,95,96,100,146),
    1: (0,2,32,96,97,100,112,918),
}
ALLOC_ENTRY = 0x101EEF8


def initial_slots(mode,count):
    """Capacity, not a total result-count oracle and not a write policy."""
    need(type(mode) is int and mode in (0,1) and type(count) is int and
         (2 if mode==0 else 0) <= count < 0x4000, "outside observed stock projection")
    return min(count,96) if mode==0 else count+64


def logical_inputs(repo,original,layout):
    m=layout.helper(repo,"media")
    with original.open("rb") as f:
        stock=layout.OriginalMP0(f,original,"7184",m,repo)
        dirs=m.directories(f,m.helpers(repo),stock.stats[0])
        start,extent,encoding=dirs["BNLZ.IOF"]
        need(not encoding and 94<=extent<64<<20,"ambiguous original IOF physical member")
        phys=layout.at(f,start,extent)
        need(digest(phys)==IOF_SHA and phys.startswith(b"zip\x01"),"wrong original IOF pin")
        wire,_=m.zip1(phys)
        rd=layout.at(f,stock.rd_at,stock.rd_extent)
        need(digest(rd)==RD_SHA and wire[:84]==rd[:84],"original IOF and RD layout/prefix mismatch")
        tag,n,extent=struct.unpack_from("<HII",wire,84)
        need(tag==21 and n==stock.rd_n and 94+extent==len(wire)==94+6*n,
             "original IOF count/extent differs")
        selected={}
        requested={(mode,k) for mode,cs in WITNESSES.items() for k in cs}
        for i,(p,w) in enumerate(struct.iter_unpack("<IH",memoryview(wire)[94:])):
            kind=(int(not p),w&0x3fff)
            if kind in requested and kind not in selected:
                need(w>>14==(2 if not p else 0),"unsupported IOF mode in original witness")
                binding=rd[94+60*i:154+60*i]
                need(len(binding)==60 and b"\0" in binding[24:],"bad source RD binding")
                selected[kind]=(wire[94+6*i:100+6*i],digest(struct.pack("<I",i)+binding))
                if selected.keys()==requested:
                    break
        need(selected.keys()==requested,"required exact original mode controls absent")
        stock.finish()
    return selected,stock.iso_sha,digest(wire)


def stock_reader(F,decoded_extent,virtual_range,raw):
    """Load the documented O32 uninitialized tail; no service fields written."""
    v=F["make"]()
    read=v.read
    start,end=virtual_range
    def with_tail(a,n):
        if start+decoded_extent<=a<=end-n:
            return bytes(v.mem.get(a+j,0) for j in range(n))
        return read(a,n)
    v.read=with_tail
    output,_=v.run(raw, entry=0x1001978,allowed=(0x1001978,0x1001A56),
                   abi={"r4":F["NODE"],"r5":F["OUT"]},output_size=12,
                   allowed_extra=((0xFF87D8,0xFF87DE),(0x1FA1000,0x1FE05D8)),budget=600)
    need(v.read(0x113F4D0,4)==bytes(4),"non-default startup attribute mode is outside this test")
    return output,v.steps


def arg_via_stock(F, projected):
    mode,count,p=struct.unpack("<III",projected)
    wanted=initial_slots(mode,count)
    setup=lambda v:v.put(F["STACK"]+16,projected[4:8])
    stages=[]
    if mode==0:
        # Exact explicit-prefix branch ends *before* the next setup call.
        _,u=F["run"](b"",0x10022E6,0x10022F2,{},0,stop=0x10022F4,setup=setup)
        got=u.val(u.ctx.registers["r13"])
        stages.append(u.steps)
        _,data=F["run"](b"",0x1002352,0x100235A,{"r13":got},0,stop=ALLOC_ENTRY)
    else:
        _,data=F["run"](b"",0x100233E,0x100235A,{},0,stop=ALLOC_ENTRY,setup=setup)
        got=data.val(data.ctx.registers["r13"])
    _,index=F["run"](b"",0x100236E,0x1002374,{"r13":got},0,stop=ALLOC_ENTRY)
    need(got==wanted and data.regs()["r4"]==60*wanted and index.regs()["r4"]==4*wanted,
         "stock allocation arguments differ from independent slot plan")
    need(data.regs()["r0"]==index.regs()["r0"]==ALLOC_ENTRY and
         data.regs()["PR"]==0x100235C and index.regs()["PR"]==0x1002376,
         "did not reach exact separate allocation calls including delay slots")
    return got,data.regs()["r4"],index.regs()["r4"],stages+[data.steps,index.steps]


def run(repo,modules,original):
    l=load_layout(repo)
    selected,iso_sha,wire_sha=logical_inputs(repo,original,l)
    r=l.helper(repo,"runtime")
    _,(_,_,F,_)=r.lab(repo,modules)
    _,_,va,vs,section_pin=next(x for x in r.STOCK if x[:2]==("NavigationRem.dll",2))
    b=(modules/"NavigationRem.dll"/"section_2.bin").read_bytes()
    need(digest(b)==section_pin and len(b)==22041 and (va,vs)==(0x10D7000,497977),
         "stock O32 extent differs")
    observations=[]
    for (mode,q),(raw,source_hash) in sorted(selected.items()):
        out,steps=stock_reader(F,len(b),(va,va+vs),raw)
        rp,rw=struct.unpack("<IH",raw)
        need(struct.unpack("<III",out)==(mode,q,0 if mode else rp) and
             rw&0x3fff==q,"stock IOF projection does not identify requested witness")
        slots,items,ix,calculation_steps=arg_via_stock(F,out)
        observations.append(dict(mode="implicit" if mode else "explicit",original_scalar=q,
            detached_initial_slots=slots,record_buffer_requested_bytes=items,
            index_buffer_requested_bytes=ix,stock_projection_steps=steps,stock_calculation_steps=calculation_steps,
            source_iof_row_sha256=digest(raw),source_owner_rd_identity_sha256=source_hash))
    negatives=[]
    for q in sorted(set(WITNESSES[0])&set(WITNESSES[1])):
        x,y=(next(t for t in observations if t["mode"]==mode and t["original_scalar"]==q)
             for mode in ("explicit","implicit"))
        a,b=x["detached_initial_slots"],y["detached_initial_slots"]
        need(a!=b,"the equal-scalar/different-mode witness did not disambiguate capacity")
        negatives.append([q,a,b])
    return l.pretty(dict(schema="omega013-iof-capacity-v1",base=BASE,iso_sha256=iso_sha,
        original_iof_sha256=IOF_SHA,original_logical_iof_sha256=wire_sha,original_rd_sha256=RD_SHA,
        exact_original_observations=observations,
        rejected_mode_independent_slots_equal_scalar_witnesses=negatives,
        verified_o32_zero_tail_bytes=vs-len((modules/"NavigationRem.dll"/"section_2.bin").read_bytes()),
        allocator_entry=f"0x{ALLOC_ENTRY:08x}",allocator_body_executed=False,
        provider_started=False,implicit_enumerated=False,actual_menu_count_proven=False,
        author_iof_or_il_emitted=False,accepted_gates=[]))


def main():
    p=ArgumentParser(description=__doc__)
    for name in ("repo","modules","original"):
        p.add_argument("--"+name,type=Path, required=True)
    args=p.parse_args()
    try:
        data=run(**vars(args))
    except (OSError,ValueError) as e:
        p.exit(2,f"refused: {e}\n")
    import sys
    sys.stdout.buffer.write(data)


if __name__=="__main__":
    main()
