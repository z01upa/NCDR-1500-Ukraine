#!/usr/bin/env python3
"""Read-only S4 storage and degree-gated OEM candidate builder analysis."""
import argparse
import collections
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0
from tools.first_street_gate import digest, EUZ, SH4

ENTRY=0x0301B2F8
HELPER=0x0301B270
SENTINEL=0xFFFF0000
NODE=0x10000000
OUT=0x11000000
ARGS=0x13000000
STACK=0x12001000


def decode(raw):
    """Parse physical S4 nodes and an independent S5 endpoint oracle."""
    s,c=zip(*struct.iter_unpack("<HH",raw[:44]))
    if s[5]-s[4]!=10*c[4] or s[6]-s[5]!=14*c[5]:
        raise ValueError("unexpected S4/S5 stride")
    incident=[[] for _ in range(c[4])]
    edges=[]
    for e,row in enumerate(struct.iter_unpack("<5HI",raw[s[5]:s[6]])):
        edges.append(row)
        for field,selector in ((3,0x1000),(4,0x2000)):
            if not row[0]&selector:
                incident[row[field]].append(e)
    heads={}
    n=0
    while n<c[4]:
        offset=s[4]+n*10
        degree=raw[offset]&15
        span=1+(degree>=5)
        if not 1<=degree<=7 or n+span>c[4]:
            raise ValueError("unsupported physical head")
        record=raw[offset:offset+span*10]
        refs=tuple(struct.unpack_from("<"+"H"*degree,record,2*span))
        word=struct.unpack_from("<H",record,4)[0]
        heads[n]={"node":n,"raw_block_offset":offset,
                  "s4_field_offset":n*10+4,"field_raw_block_offset":offset+4,"raw_record":record.hex(),
                  "raw_field":record[4:6].hex(),"word":word,"degree":degree,
                  "adj":list(refs),"oracle":incident[n],
                  "oracle_match":sorted(refs)==incident[n] and (span==1 or not incident[n+1]),
                  "field_is_active_candidate":degree>=2,
                  "candidate_reference":word if word<c[5] else None,
                  "validation_status":("ACTIVE_AND_INCIDENT" if degree>=2 and word in incident[n]
                                       else "INACTIVE_IN_BUILDER" if degree==1 else "UNRESOLVED"),
                  "edge_count_for_bounds":c[5]}
        n+=span
    return heads,edges


def independent_candidates(record):
    """The bounded builder's low twelve key bits, not a general S4 model."""
    degree=record[0]&15
    if degree>8:
        raise ValueError("unsupported degree")
    return [x&0xfff for x in struct.unpack_from("<"+"H"*degree,record,2 if degree<=4 else 4)]


class VM:
    """Fail-closed p-code execution of two hash-pinned routines, no kernel/hook."""
    def __init__(self,rom):
        import pypcode
        self.ctx=pypcode.Context("SuperH4:LE:32:default")
        self.rom=rom
        self.mem={}
        self.reg={}
        self.unique={}
        self.cache={}
        self.events=[]
        self.pc=0
        self.reads=[]
        self.writes=[]
        self.base=0x02FD1000

    def put(self,a,data):
        for i,b in enumerate(data):self.mem[a+i]=b

    def read(self,a,n):
        if self.base<=a and a+n<=self.base+len(self.rom):
            return self.rom[a-self.base:a-self.base+n]
        if any(a+i not in self.mem for i in range(n)):
            raise ValueError(f"unmapped operand {a:08x}/{n} at {self.pc:08x}")
        data=bytes(self.mem[a+i] for i in range(n))
        self.reads.append({"addr":a,"size":n,"value":int.from_bytes(data,"little")})
        return data

    def val(self,v):
        if v.space.name=="const":return v.offset
        if v.space.name=="ram":return int.from_bytes(self.read(v.offset,v.size),"little")
        d={"register":self.reg,"unique":self.unique}[v.space.name]
        return sum(d.get(v.offset+i,0)<<(i*8) for i in range(v.size))

    def set(self,v,x):
        d={"register":self.reg,"unique":self.unique}[v.space.name]
        for i in range(v.size):d[v.offset+i]=(x>>(8*i))&255

    def regs(self):
        return {n:self.val(self.ctx.registers[n]) for n in ("r0","r1","r2","r3","r4","r5","r6","r7","r8","r9","r10","r11","r12","r15","PR")}

    def run(self,row,*,entry=ENTRY,abi=None,setup=None,allowed=(HELPER,0x0301B3F2),
            watch=None,observer=None,copy_target=None,budget=500,output_size=64,stop_at=SENTINEL,allowed_extra=(),copy_sites=None):
        self.mem.clear();self.reg.clear();self.unique.clear();self.events.clear()
        self.put(NODE,row)
        self.put(OUT,b"\0"*output_size)
        self.put(ARGS,b"\0"*12)
        self.put(STACK-0x100,b"\0"*0x140)
        # Direct ABI call, not a runtime context. Scalar/header-copy args zero.
        self.put(STACK+16,struct.pack("<I",ARGS))
        registers=dict(r4=OUT,r5=0,r6=0,r7=NODE,r15=STACK,PR=SENTINEL)
        registers.update(abi or {})
        for n,v in registers.items():self.set(self.ctx.registers[n],v)
        if setup:setup(self)
        pc=entry
        self.steps=0
        for _ in range(budget):
            self.steps+=1
            if pc==stop_at:break
            if not any(a<=pc<=b for a,b in (allowed,*allowed_extra)):
                raise ValueError(f"external control transfer {pc:08x}")
            self.pc=pc
            self.reads=[];self.writes=[]
            old=self.regs()
            # The SLEIGH CALL IR does not model the architectural BSR link.
            # SH-4 BSR stores PC+4 in PR before its delay-slot instruction.
            word=int.from_bytes(self.read(pc,2),"little")
            if word>>12 == 0xB or word&0xf0ff == 0x400b:
                self.set(self.ctx.registers["PR"], pc+4)
            if pc not in self.cache:
                b=self.read(pc,8)
                self.cache[pc]=self.ctx.translate(b,pc,max_instructions=1).ops
            ops=self.cache[pc]
            nextpc=pc+2
            i=0
            while i<len(ops):
                op=ops[i];name=str(op.opcode).split(".")[-1];ins=op.inputs
                special=name in ("IMARK","BRANCH","CBRANCH","CALL")
                a=[v.offset if special and v.space.name in ("ram","const") else self.val(v) for v in ins]
                def signed(x,n):
                    return x-(1<<(n*8)) if x&(1<<(n*8-1)) else x
                v=None
                if name=="IMARK":
                    nextpc=max(u.offset+u.size for u in ins)
                elif name=="COPY":v=a[0]
                elif name=="LOAD":v=int.from_bytes(self.read(a[1],op.output.size),"little")
                elif name=="STORE":
                    prior=bytes(self.mem.get(a[1]+j,0) for j in range(ins[2].size))
                    self.put(a[1],a[2].to_bytes(ins[2].size,"little"))
                    self.writes.append({"addr":a[1],"size":ins[2].size,"value":a[2],
                                        "before":int.from_bytes(prior,"little")})
                elif name in ("BRANCH","CBRANCH","CALL","CALLIND","RETURN","BRANCHIND"):
                    if name!="CBRANCH" or a[1]:
                        if ins[0].space.name=="const" and name in ("BRANCH","CBRANCH"):
                            i+=signed(a[0],ins[0].size);continue
                        nextpc=a[0]
                        if copy_target is not None and name in ("CALL","CALLIND") and nextpc==copy_target:
                            args=self.regs()
                            dst, src, length=args["r4"],args["r5"],args["r6"]
                            sites=copy_sites or {0x0304D886:(10,10)}
                            if pc not in sites or not sites[pc][0]<=length<=sites[pc][1]:
                                raise ValueError("unexpected copy")
                            data=self.read(src,length)
                            old_bytes=bytes(self.mem[dst+j] for j in range(length))
                            self.reads[-1]["modeled_memcpy"]=True
                            self.writes.append({"addr":dst,"size":length,"value":int.from_bytes(data,"little"),
                                                "before":int.from_bytes(old_bytes,"little"),"modeled_memcpy":True})
                            self.put(dst,data)
                            self.set(self.ctx.registers["r0"],dst)
                            nextpc=self.val(self.ctx.registers["PR"])
                        break
                elif name in ("INT_ADD","INT_SUB","INT_MULT","INT_AND","INT_OR","INT_XOR",
                              "INT_EQUAL","INT_NOTEQUAL","INT_LESS","INT_LESSEQUAL","BOOL_AND","BOOL_OR","BOOL_XOR"):
                    import operator as o
                    f={"INT_ADD":o.add,"INT_SUB":o.sub,"INT_MULT":o.mul,"INT_AND":o.and_,
                       "INT_OR":o.or_,"INT_XOR":o.xor,"INT_EQUAL":o.eq,"INT_NOTEQUAL":o.ne,
                       "INT_LESS":o.lt,"INT_LESSEQUAL":o.le,"BOOL_AND":o.and_,"BOOL_OR":o.or_,"BOOL_XOR":o.xor}[name]
                    v=f(*a)
                elif name in ("INT_SLESS","INT_SLESSEQUAL"):
                    x,y=[signed(z,o.size) for z,o in zip(a,ins)]
                    v=x<y if name=="INT_SLESS" else x<=y
                elif name=="INT_LEFT":v=a[0]<<min(a[1],ins[0].size*8)
                elif name=="INT_RIGHT":v=a[0]>>a[1]
                elif name=="INT_SRIGHT":v=signed(a[0],ins[0].size)>>a[1]
                elif name in ("INT_ZEXT","SUBPIECE"):v=a[0]>>(8*a[1]) if name=="SUBPIECE" else a[0]
                elif name=="INT_SEXT":v=signed(a[0],ins[0].size)
                elif name=="BOOL_NEGATE":v=not a[0]
                elif name=="INT_NEGATE":v=~a[0]
                elif name=="INT_2COMP":v=-a[0]
                else:raise ValueError(f"unsupported {name} at {pc:08x}")
                if v is not None:self.set(op.output,int(v))
                i+=1
            if observer:
                for kind,entries in (("READ",self.reads),("WRITE",self.writes)):
                    for e in entries:
                        matches=[label for lo,hi,label in watch or () if e["addr"]<hi and lo<e["addr"]+e["size"]]
                        if matches:
                            observer(dict(kind=kind,**e,pc=f"0x{pc:08X}",next_pc=f"0x{nextpc:08X}",
                                          registers_before=old,registers_after=self.regs(),provenance=matches))
            accesses=[e for e in self.reads if NODE<=e["addr"]<NODE+len(row)]
            outs=[e for e in self.writes if OUT<=e["addr"]<OUT+64]
            if accesses or outs or pc in (0x301b32e,0x301b338,0x301b386,0x301b350,0x301b39e):
                self.events.append(dict(pc=f"0x{pc:08X}",bytes=self.read(pc,2).hex(),
                                        next=f"0x{nextpc:08X}",reads=accesses,writes=outs,
                                        registers_before=old,registers_after=self.regs()))
            pc=nextpc
        else:raise ValueError("step budget")
        return bytes(self.mem[OUT+i] for i in range(output_size)),list(self.events)


def replay(rom,record):
    output,events=VM(rom).run(record)
    expected=independent_candidates(record)
    actual=[struct.unpack_from("<I",output,20+4*i)[0]&0xfff for i in range(len(expected))]
    writes=[e for t in events for e in t["writes"] if OUT+20<=e["addr"]<OUT+64]
    if actual!=expected or len(writes)!=len(expected):
        raise ValueError("independent candidate kernel differs from actual OEM stores")
    return {"keys":actual,"trace":events,"field_read":any(
        item["addr"]<=NODE+4<item["addr"]+item["size"] for event in events for item in event["reads"])}


def extract(module):
    code=module/"modules"/"NavigationRem.dll"/"section_0.bin"
    if digest(code)!=SH4:raise ValueError("unexpected firmware code")
    return code.read_bytes()


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for a in ("source","module-root","baseline","manifest","out"):
        ap.add_argument("--"+a,type=Path,required=True)
    ap.add_argument("--other-source",action="append",type=Path,default=[])
    a=ap.parse_args()
    if digest(a.source)!=EUZ:
        raise ValueError("unexpected original")
    manifest=json.loads(a.manifest.read_text())["files"]
    for n,d in manifest.items():
        if Path(n).name!=n or any(digest(root/n)!=d["sha256"] for root in (a.baseline,a.source.parent)):
            raise ValueError("baseline mismatch: "+n)
    heads,edges=decode(mp0.raw_block(a.source,1770))
    target=heads[189]
    # Controls by structural category, not by known expected field values.
    control_ids=[next(n for n,x in heads.items() if n!=189 and x["degree"]==d and x["word"]!=target["word"] and x["oracle_match"])
                 for d in (1,2,3,5)]
    rom=extract(a.module_root)
    traces={n:replay(rom,bytes.fromhex(heads[n]["raw_record"])) for n in [189,*control_ids]}
    cohort=[]
    for path,blocks in [(a.source,(1769,1770,1771)),*((p,(0,1,2)) for p in a.other_source)]:
        if mp0.inspect(path)["mode"]!="STRICT_KNOWN_PROFILE":raise ValueError("unidentified comparison original")
        for b in blocks:
            for n,x in decode(mp0.raw_block(path,b))[0].items():
                cohort.append(dict(disc=path.name,block=b,**x))
    group=collections.Counter()
    for x in cohort:
        active=x["word"] in x["oracle"]
        group[(x["degree"],x["field_is_active_candidate"],active,x["word"]==0)]+=1
    a.out.mkdir(exist_ok=False)
    with (a.out/"comparisons.csv").open("x") as f:
        fields=list(cohort[0]); cw=csv.DictWriter(f,fields);cw.writeheader()
        for x in cohort:cw.writerow(x)
    result=dict(verdict="FIELD_ENCODING_VERIFIED_BUILDER_NONCONSUMPTION_ONLY",
                source_sha256=EUZ,firmware_sha256=SH4,baseline_files_verified=len(manifest),
                target=target,controls={n:heads[n] for n in control_ids},
                same_numeric_edge={"id":target["word"],"record":edges[target["word"]]},
                cohort=[dict(degree=k[0],active_slot=k[1],contains_endpoint_membership=k[2],zero=k[3],count=n)
                        for k,n in sorted(group.items())],
                traces=traces,original_unchanged=digest(a.source)==EUZ,
                modified_mp0_created=False,
                inactive_degree_one_outside_local_edge_domain=sum(x["degree"]==1 and x["candidate_reference"] is None for x in cohort),
                inactive_degree_one_odd_words=sum(x["degree"]==1 and x["word"]%2 for x in cohort))
    (a.out/"field291.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="traces"},indent=2))


if __name__=="__main__":
    main()
