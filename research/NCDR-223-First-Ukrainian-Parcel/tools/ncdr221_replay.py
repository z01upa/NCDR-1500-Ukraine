#!/usr/bin/env python3
"""NCDR-221 bounded SH4 replay; no WinCE, file handles, patches, or media writes."""
import argparse,json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.PARCEL_PROVENANCE_VALIDATOR import *
from tools.s4_field_291 import VM,NODE,OUT,ARGS,STACK,extract
from tools.ncdr217_s0 import spatial_search,coord_reader

def pack(*ns): return struct.pack("<"+"I"*len(ns),*ns)
def h(x):return f"0x{x:08X}"
class RelocatedVM(VM):
    # Only four verified code-pointer literals. Do not patch ROM or map an
    # apparently valid kernel/file context. The runtime delta comes from
    # the recovered module section table (0x010... -> 0x030...).
    literals={0x03019C50:0x010204E8,0x03019C4C:0x01019C64,
              0x03019C40:0x01019C0C,0x03019C54:0x01019C94}
    def __init__(self,rom):
        super().__init__(rom)
        self.branch_sample=[]
        self.previous=None
    def read(self,a,n):
        b=super().read(a,n)
        key=(a,self.val(self.ctx.registers["r15"]))
        if n==2 and a==self.pc and a in (0x030201E6,0x030201E8,0x030201EA,0x030201EE,0x030201F0,0x030201F2,0x030201F4,
              0x03019C18,0x03020550) and key!=self.previous and len(self.branch_sample)<8:
            self.previous=key
            self.branch_sample.append(dict(pc=h(a),raw=b.hex(),registers_before=self.regs()))
        if n==4 and a in self.literals:
            if b!=pack(self.literals[a]): raise ValueError("invalid OEM relocation")
            return pack(self.literals[a]+0x02000000)
        return b

def execute(rom,data,start,end,abi,layout=None,watch=(),stop=None,out=64,extra=(),vm_type=VM,budget=50000):
    vm=vm_type(rom); events=[]
    def observer(e):
        pc=int(e["pc"],16)
        e["instruction_bytes"]=rom[pc-vm.base:pc-vm.base+2].hex()
        op=vm.ctx.disassemble(rom[pc-vm.base:pc-vm.base+4],base_address=pc,max_instructions=1).instructions[0]
        e["disassembly"]=op.mnem+" "+op.body
        events.append(e)
    value,_=vm.run(data,entry=start,allowed=(start,end),abi=abi,
        setup=lambda v:[v.put(a,b) for a,b in (layout or {}).items()],watch=watch,
        observer=observer,output_size=out,budget=budget,
        allowed_extra=extra,**({} if stop is None else {"stop_at":stop}))
    return vm,value,events

def rectangle(rom,box_bytes,query,ordinal=0,table_bytes=None):
    b=box_bytes if table_bytes is None else table_bytes
    p=struct.pack("<ii",*query)
    vm,_,trace=execute(rom,b,0x03019C64,0x03019C92,dict(r4=ARGS,r5=ordinal,r6=ARGS+8),
        {ARGS:pack(NODE,0)+p},((NODE,NODE+len(b),"OEM_16_BYTE_RECTANGLES"),(ARGS,ARGS+16,"QUERY_AND_TABLE_PTR")))
    result=vm.regs()["r0"]
    if result!=contains(struct.unpack("<4i",box_bytes),query): raise ValueError("OEM rectangle mismatch")
    return dict(ordinal=ordinal,query=query,result=result,steps=vm.steps,trace=trace,
                rejecting_pc=trace[-1]["pc"] if result==0 else None)

def tree_search(rom,rectangles,query):
    count=len(rectangles)//16
    q=ARGS+8
    # 0x03019B48 seeds eight bounds/axis values. Its four nonconstant
    # fields come from the unobserved dataset registry; use the known MP0
    # envelope from outside the engine only as a potential test fixture.
    boxes=list(struct.iter_unpack("<4i",rectangles))
    b=[(min if i<2 else max)(r[i] for r in boxes) for i in range(4)]
    fixture=struct.pack("<8i",b[2],-18000000,18000000,b[0],b[3],-9000000,9000000,b[1])
    vm,value,events=execute(rom,rectangles,0x03019BC4,0x03019C08,
      dict(r4=q,r5=ARGS+16,r6=count,r7=ARGS),
      {ARGS:pack(NODE,0)+struct.pack("<ii",*query)+fixture,STACK+16:pack(OUT,16),
       0x010DD9E4:pack(0),0x010DEDF8:bytes(0x28),STACK-0x1000:bytes(0x1000)},
      ((OUT,OUT+32,"REPORTED_ORDINAL"),),
      extra=((0x03019C0C,0x03019C1C),(0x03019C64,0x03019CE0),(0x030201BC,0x03020350),
             (0x030204E8,0x03020562)),vm_type=RelocatedVM,budget=120000)
    n=vm.regs()["r0"]
    return dict(query=query,ordinals=list(struct.unpack_from("<"+"H"*n,value)),
                steps=vm.steps,scope="HOST_PERTURBATION: candidate initial search window; no live registry",
                window=struct.unpack("<8i",fixture),trace=events,branch_sample=vm.branch_sample,
                branch_sample_scope="First eight selected landmarks; not a complete instruction log")

def pair_decoders(rom,row):
    result={}
    for name,entry,end,chunk in (("rectangle",0x0304D588,0x0304D63E,row[:16]),
                                ("extent",0x0304D640,0x0304D6B0,row[16:])):
        vm,value,trace=execute(rom,chunk,entry,end,dict(r4=OUT,r5=NODE),
                                watch=((NODE,NODE+len(chunk),"DISK_ROW"),(OUT,OUT+len(chunk),"RAM_ENTRY")))
        if value[:len(chunk)]!=chunk: raise ValueError("OEM catalogue byte order mismatch")
        result[name]=dict(entry=h(entry),size=len(chunk),trace=trace)
    return result

def extent_bridge(rom,rows,meta):
    i=meta["index"]
    extents=b"".join(rows[p+16:p+24] for p in range(0,len(rows),24))
    vm,_,trace=execute(rom,extents,0x0300DB3E,0x0300DB5A,
      dict(r6=ARGS,r0=8*i,r4=0,r5=ARGS,r14=STACK+0x40,r11=ARGS+16),
      {ARGS:pack(0,0,0,NODE,OUT),STACK+16:bytes(8)},
      ((NODE,NODE+len(extents),"OEM_8_BYTE_EXTENTS"),(STACK+16,STACK+24,"OUTGOING_ARGUMENTS")),
      stop=0x0300DB5A)
    params=dict(offset=int.from_bytes(vm.read(STACK+20,4),"little"),
                raw_size=int.from_bytes(vm.read(STACK+16,4),"little"),packed_size=vm.regs()["r7"])
    if any(meta[k]!=v for k,v in params.items()): raise ValueError("OEM extent lookup disagrees")
    return dict(result=params,trace=trace,stop_before_call="0x0300DB5A",callee="0x0301E290",
                registers_before_call=vm.regs(),
                outgoing_delay_slot="0x0300DB5C copies r13 to r5; no file identity asserted",
        resource_id="unknown; zero placeholder in fixture, not a live handle",
                scope="Authored RAM fixture populated with original disk extents; no I/O invoked")

def dispatch(rom,raw):
    s,c=zip(*struct.iter_unpack("<HH",raw[:44]))
    original=coord_reader(raw[s[0]:s[1]],c[0],True)[0]
    if tuple(original[189])!=DONOR: raise ValueError("donor node mismatch")
    vm,value,trace=execute(rom,raw,0x0304DBE8,0x0304DC90,
       dict(r4=ARGS,r5=NODE,r6=NODE,r7=2),{ARGS:bytes(0x64)+pack(OUT),STACK+16:pack(2)},
       ((ARGS+0x1c,ARGS+0x24,"S0_POINTER_AND_COUNT"),(NODE,NODE+8,"DIRECTORY")),
       stop=0x0304DC92,out=12*len(original),extra=((0x0304D6F0,0x0304D7E2),))
    if [(x,y) for x,y,_ in struct.iter_unpack("<iiI",value)]!=original:
        raise ValueError("OEM dispatcher S0 readback mismatch")
    found=spatial_search(rom,original,{},(*DONOR,0))
    if found["physical_index"]!=189: raise ValueError("OEM in-parcel lookup mismatch")
    return dict(payload_sha256=sha(raw),s0_count=len(original),s0_ram_sha256=sha(value),node_lookup=found,
                trace=trace,steps=vm.steps,stop="0x0304DC92 before S1",
                context="direct bounded RAM ABI; not actual loader context")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("source","module-root","out"):p.add_argument("--"+n,required=True,type=Path)
    p.add_argument("--other",nargs=2,required=True,type=Path)
    a=p.parse_args()
    rom=extract(a.module_root)
    meta,rows,boxes,raw=validate(a.source)
    i=meta["index"]; row=rows[24*i:24*i+24]
    positives=pair_decoders(rom,row)
    rectangles=b"".join(rows[k:k+16] for k in range(0,len(rows),24))
    hit=rectangle(rom,row[:16],DONOR,i,rectangles)
    tree=tree_search(rom,rectangles,DONOR)
    if tree["ordinals"]!=[i]:
        raise ValueError("OEM tree traversal did not emit the independent donor ordinal")
    box=boxes[i]
    bounds=[rectangle(rom,row[:16],q) for q in ((box[0],box[1]),(box[2],box[3]),(box[0]-1,box[1]),
            (box[2]+1,box[3]),(box[0],box[1]-1),(box[2],box[3]+1))]
    dn=[]
    for path in (a.source,*a.other):
        hdr,rr,bb=table(path)
        k=max(range(len(bb)), key=lambda j:bb[j][2])
        hdrbox=struct.unpack_from("<4i",hdr,94)
        if hdrbox!=tuple((min if j<2 else max)(b[j] for b in bb) for j in range(4)):
            raise ValueError("envelope mismatch")
        if any(contains(b,DNIPRO) for b in bb) or DNIPRO[0]<=bb[k][2]:
            raise ValueError("unexpected catalogue result")
        rejected=tree_search(rom,b"".join(rr[j:j+16] for j in range(0,len(rr),24)),DNIPRO)
        if rejected["ordinals"] or not any(e["pc"]=="0x030201EA" for e in rejected["branch_sample"]):
            raise ValueError("root eastern bound not established")
        dn.append(dict(early_tree_rejection=rejected,file=path.name,sha256=file_sha(path),header_bbox=hdrbox,rightmost_ordinal=k,
                       rightmost_control=rectangle(rom,rr[24*k:24*k+16],DNIPRO),
                       hits=0,total=len(bb),east_gap_1e5=DNIPRO[0]-bb[k][2]))
    def put(name,thing):
        a.out.mkdir(parents=True,exist_ok=True)
        (a.out/name).write_text(json.dumps(thing,indent=2,ensure_ascii=False)+"\n")
    put("DONOR_BLOCK_SHA256_VALIDATION.json",meta)
    put("OEM_BLOCK_LOAD_TRACE.json",dict(status="HOST_PERTURBATION",
        tree_candidate=tree,catalogue_row_decode=positives,rectangle_callback=hit,boundary_controls=bounds,
        extent_tuple=extent_bridge(rom,rows,meta),oem_buffer_dispatch=dispatch(rom,raw),
        host_inflate="zlib exact bounded read; SHA-256 pinned; NOT OEM inflate"))
    put("UKRAINIAN_COORDINATE_REJECTION.json",dict(coordinate_1e5=DNIPRO,status="PARCEL_RECTANGLE_REJECTED_ON_ORIGINAL_CATALOGS",
        native_runtime_first_rejection="UNKNOWN; upstream runtime region registry not captured",
        proof="OEM tree takes 0x030201EA at the root with an envelope-based RAM fixture; independent scan and callback also exclude all original physical boxes.",
        rejection_in_isolated_oem_search="0x030201E6 rejects query longitude above the supplied region-window xmax; 0x030201EA exits before parcel callback",
        files=dn))
    if file_sha(a.source)!=EUZ: raise ValueError("original changed")
if __name__=="__main__": main()
