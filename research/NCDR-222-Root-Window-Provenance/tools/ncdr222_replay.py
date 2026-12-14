#!/usr/bin/env python3
"""Trace OEM root-window provenance; original MP0 and SH4 sections read only."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.PARCEL_PROVENANCE_VALIDATOR import DONOR,DNIPRO,EUZ,file_sha,sha,table,contains
from tools.ncdr221_replay import RelocatedVM,execute,pack,h
from tools.s4_field_291 import NODE,ARGS,OUT,STACK,extract

class Probe(RelocatedVM):
    literals=dict(RelocatedVM.literals)
    literals.update({0x03019C44:0x0101A818,0x0301AE94:0x0104D4E0})
    def __init__(self,rom):
        super().__init__(rom)
        self.count=Counter()
        self.checks=[]
        self.last_instruction=None
        self.east_failures=[]
        self.current_ordinal=None
        self.addresses=set()
        self.first_ordinal_checks=[]
        self.accepted=[]
    def read(self,a,n):
        v=super().read(a,n)
        key=(a,self.val(self.ctx.registers["r15"]))
        if a==self.pc and n==2 and key!=self.last_instruction:
            self.last_instruction=key
            self.count[a]+=1
            if a in (0x030201E6,0x030201EA,0x030201F0,0x030201F4,0x03020202,0x03020204,
                     0x0302020A,0x0302020E,0x03019C72,0x03019C78,0x03019C80,0x03019C86) and len(self.checks)<24:
                self.checks.append(dict(pc=h(a),instruction_bytes=v.hex(),registers=self.regs()))
            if a==0x03019C64:
                i=self.val(self.ctx.registers["r5"])
                self.addresses.add(i)
                self.current_ordinal=i
                if len(self.first_ordinal_checks)<16: self.first_ordinal_checks.append(i)
            if a==0x03019C78:
                xmax=self.val(self.ctx.registers["r3"])
                longitude=self.val(self.ctx.registers["r4"])
                def signed(x): return x-2**32 if x&2**31 else x
                if signed(xmax)<signed(longitude):
                    self.east_failures.append(dict(physical_catalogue_index=self.current_ordinal,
                         xmax=signed(xmax),longitude=signed(longitude),branch="0x03019C7A -> 0x03019C8E"))
            if a==0x03019C8A:
                self.accepted.append(self.val(self.ctx.registers["r5"])//16)
        return v

def header_request(rom):
    # Direct fragment after 0x0300CF04; file selector/identifier intentionally not resolved.
    vm,_,trace=execute(rom,b"",0x0301ADB4,0x0301ADC4,
        dict(r11=0,r12=ARGS,r9=ARGS+4,r0=0x20),{ARGS:pack(0, NODE)},
        ((STACK+16,STACK+20,"RESOURCE_RELATIVE_OFFSET"),),stop=0x0101E4BC)
    size=vm.regs()["r7"]; off=int.from_bytes(vm.read(STACK+16,4),"little")
    if (off,size)!=(94,20): raise ValueError("OEM header resource request differs")
    return off,size,trace

def initialize(rom,header,slot=1):
    # Resource-service read itself is not executed. Its observed +94 boundary
    # supplies the authenticated bytes, then genuine parsing and initialization run.
    registers=0x01136EC0
    row=registers+36*slot
    original=bytearray(36)
    vm,_,parse_events=execute(rom,header,0x0301ADD6,0x0301ADEA,
        dict(r9=ARGS,r10=0,r11=36*slot,r12=registers),
        {ARGS:pack(NODE), row:original},
        ((NODE,NODE+len(header),"RESOURCE_READBACK"),(row,row+36,"MAP_DESCRIPTOR")),
        extra=((0x0304D4E0,0x0304D586),),stop=0x0301ADEA,vm_type=Probe)
    parsed=vm.read(row,36)
    bb=struct.unpack_from("<4i",header)
    if struct.unpack_from("<4i",parsed,16)!=bb or struct.unpack_from("<I",parsed,4)[0]!=struct.unpack_from("<H",header,18)[0]:
        raise ValueError("native header parse disagrees with direct LE control")
    vm,window,init_events=execute(rom,b"",0x03019B48,0x03019BC0,
        dict(r4=slot,r5=OUT),
        {0x01137190:pack(slot+1),row:parsed},
        ((row,row+36,"SELECTED_DESCRIPTOR"),(OUT,OUT+32,"ROOT_WINDOW")),
        extra=((0x0301A818,0x0301A852),),vm_type=Probe)
    window=window[:32]
    actual=struct.unpack("<8i",window)
    expected=(bb[2],-18000000,18000000,bb[0],bb[3],-9000000,9000000,bb[1])
    if actual!=expected: raise ValueError(f"root initializer disagrees: {actual} != {expected}")
    return window,dict(descriptor_selector_fixture=slot,descriptor_bbox=bb,window_i32=actual,
                       parse_trace=parse_events,root_initializer_trace=init_events)

def search(rom,rects,window,query):
    n=len(rects)//16
    vm,value,events=execute(rom,rects,0x03019BC4,0x03019C08,
         dict(r4=ARGS+8,r5=ARGS+16,r6=n,r7=ARGS),
         {ARGS:pack(NODE,0)+struct.pack("<ii",*query)+window,
          STACK+16:pack(OUT,64),0x010DD9E4:pack(0),0x010DEDF8:bytes(0x28),STACK-0x2000:bytes(0x2000)},
         ((OUT,OUT+128,"PROVEN_ORDINAL_STORES"),),extra=((0x03019C0C,0x03019C1C),
           (0x03019C64,0x03019CE0),(0x030201BC,0x03020350),(0x030204E8,0x03020562)),
         vm_type=Probe,budget=160000,out=128)
    ords=list(struct.unpack_from("<"+"H"*vm.regs()["r0"],value))
    return dict(query=query,ordinals=ords,steps=vm.steps,
       visits={h(pc):vm.count[pc] for pc in (0x030201E6,0x030201EA,0x030201F0,0x030201F4,
         0x03020202,0x03020204,0x0302020A,0x0302020E,0x03019C64,0x03019C8A,0x03019C8E,0x03019C18,
         0x03020308,0x03020314,0x03020330,0x0302033C)},
       actual_rectangle_ids=sorted(vm.addresses),checked_order_prefix=vm.first_ordinal_checks,
       accepted_by_bbox=vm.accepted,rectangles_rejected_east=vm.east_failures,comparisons_prefix=vm.checks,ordinal_writes=events)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("module-root","out"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--files",nargs=3,type=Path,required=True)
    a=p.parse_args()
    rom=extract(a.module_root)
    off,n,read_boundary=header_request(rom)
    sources={}
    checks=[]
    expanded={}
    def must(name,value):
        if not value:raise ValueError(name)
        checks.append(name)
    for path in a.files:
        file_hash=file_sha(path)
        hdr,rows,boxes=table(path)
        bw,data=initialize(rom,hdr[off:off+n])
        rects=b"".join(rows[i:i+16] for i in range(0,len(rows),24))
        box=struct.unpack_from("<4i",hdr,94)
        x0,y0,x1,y1=box
        must(path.name+" envelope agrees with all physical rectangles",
             box==tuple((min if i<2 else max)(r[i] for r in boxes) for i in range(4)))
        original=search(rom,rects,bw,DNIPRO)
        must(path.name+" stock Dnipro x upper rejects at root",original["visits"]["0x030201EA"]==1 and not original["ordinals"])
        changed=bytearray(hdr[off:off+n]); struct.pack_into("<i",changed,8,DNIPRO[0])
        wide,wdata=initialize(rom,changed)
        nxt=search(rom,rects,wide,DNIPRO)
        must(path.name+" only one word changed in window",bw[4:]==wide[4:] and bw[:4]!=wide[:4])
        must(path.name+" Dnipro enters child search without emitting any block",
             bool(nxt["actual_rectangle_ids"]) and not nxt["ordinals"] and not nxt["accepted_by_bbox"] and
             not any(contains(b,DNIPRO) for b in boxes))
        must(path.name+" each tested Dnipro rectangle fails exact xmax comparison",
             len(nxt["rectangles_rejected_east"])==nxt["visits"]["0x03019C8E"]==
             len(nxt["actual_rectangle_ids"]) and
             all(boxes[e["physical_catalogue_index"]][2]==e["xmax"] and e["longitude"]==DNIPRO[0]
                 for e in nxt["rectangles_rejected_east"]))
        sources[path.name]=dict(sha256=file_hash,original=data,original_header_slice_sha256=sha(hdr[off:off+n]),expanded_fixture=wdata)
        expanded[path.name]=dict(original=original,with_xmax_equal_to_dnipro=nxt,original_rectangles=len(boxes),
                                  unchanged_catalogue_sha256=sha(rows))
        if path.name=="EUZ.MP0":
            must("original donor file hash",file_hash==EUZ)
            cases={"kosice":DONOR,"east_equal":(x1,DONOR[1]),"east_out":(x1+1,DONOR[1]),
                   "north_equal":(DONOR[0],y1),"north_out":(DONOR[0],y1+1),
                   "south_equal":(DONOR[0],y0),"south_out":(DONOR[0],y0-1),
                   "west_equal":(x0,DONOR[1]),"west_out":(x0-1,DONOR[1])}
            bounds={k:search(rom,rects,bw,v) for k,v in cases.items()}
            must("stock Kosice OEM ordinal",bounds["kosice"]["ordinals"]==[1770])
            for k,pc in (("east","0x030201EA"),("north","0x03020204"),("south","0x0302020E"),("west","0x030201F4")):
                eq,out=bounds[k+"_equal"],bounds[k+"_out"]
                must(k+" inclusive at the root",bool(eq["actual_rectangle_ids"]))
                must(k+" 1 unit outside rejects before any callback",out["visits"][pc]==1 and not out["actual_rectangle_ids"])
        must(path.name+" original hash unchanged after research",file_sha(path)==file_hash)
    a.out.mkdir(parents=True,exist_ok=True)
    def put(name,data):(a.out/name).write_text(json.dumps(data,indent=2,ensure_ascii=False)+"\n")
    put("ROOT_WINDOW_PROVENANCE.json",dict(status="STATIC_AND_HOST_PERTURBATION",resource_read=dict(offset=off,length=n,argument_trace=read_boundary),
      sources=sources,native_file_binding="not executed",window_formula=["xmax","-18000000","18000000","xmin","ymax","-9000000","9000000","ymin"]))
    put("BOUNDARY_TESTS.json",bounds)
    put("NEXT_REJECTION_POINT.json",dict(status="HOST_PERTURBATION",no_oem_firmware_written=True,
       datasets=expanded,verdict="No original physical rectangle emitted an ordinal after widening root xmax. Upstream active selection still not exercised; file and payload not reached."))
    put("TEST_RESULTS.json",dict(checks=checks,number=len(checks),failures=0))
if __name__=="__main__":main()
