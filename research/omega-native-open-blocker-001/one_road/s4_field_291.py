# VM extracted unmodified from OMEGA tools/s4_field_291.py (85d497e6d54d240f9b0823cd10a002cb3f3f308b5f781a9d04e9736280519550), unused street imports omitted.
import struct
ENTRY=0x0301B2F8
HELPER=0x0301B270
SENTINEL=0xFFFF0000
NODE=0x10000000
OUT=0x11000000
ARGS=0x13000000
STACK=0x12001000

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
            watch=None,observer=None,copy_target=None,budget=500,output_size=64,stop_at=SENTINEL,allowed_extra=(),copy_sites=None,call_hooks=None,
            checkpoint_at=(), checkpoint_observer=None, resume=None):
        if resume is not None:
            if setup is not None or abi is not None:
                raise ValueError("resume cannot override initial RAM/registers")
            from tools.ncdr228_checkpoint import restore
            pc=restore(self, resume, row, output_size, stop_at)
        else:
            pc=self._prepare_run(row, entry, abi, setup, output_size)
        for _ in range(budget):
            if pc==stop_at:
                self.steps+=1  # Preserve the pre-checkpoint VM step-count convention.
                break
            if not any(a<=pc<=b for a,b in (allowed,*allowed_extra)):
                self.steps+=1
                raise ValueError(f"external control transfer {pc:08x}")
            if checkpoint_observer is not None and pc in checkpoint_at:
                from tools.ncdr228_checkpoint import capture
                checkpoint_observer(capture(self,pc,row,output_size,stop_at))
            self.steps+=1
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
                elif name=="INT_CARRY":v=(a[0]+a[1])>=(1<<(8*ins[0].size))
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
                        hook=(call_hooks or {}).get((pc,nextpc)) if name in ("CALL","CALLIND") else None
                        if hook is not None:
                            hook(self)
                            nextpc=self.val(self.ctx.registers["PR"])
                        elif copy_target is not None and name in ("CALL","CALLIND") and nextpc==copy_target:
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
                elif name in ("FLOAT_INT2FLOAT","FLOAT_FLOAT2FLOAT","FLOAT_TRUNC",
                              "FLOAT_ADD","FLOAT_SUB","FLOAT_MULT","FLOAT_DIV",
                              "FLOAT_EQUAL","FLOAT_NOTEQUAL","FLOAT_LESS","FLOAT_LESSEQUAL",
                              "FLOAT_NEG","FLOAT_ABS","FLOAT_NAN"):
                    # Bounded SH4 experiment uses IEEE binary32/binary64. Refuse
                    # unsupported widths and exceptional casts, do not mask them.
                    import math
                    formats={4:"<f",8:"<d"}
                    def fp(j):
                        size=ins[j].size
                        if size not in formats:raise ValueError("unsupported FP input width")
                        return struct.unpack(formats[size],a[j].to_bytes(size,"little"))[0]
                    if name=="FLOAT_INT2FLOAT":
                        f=float(signed(a[0],ins[0].size))
                    elif name=="FLOAT_TRUNC":
                        f=fp(0);width=op.output.size*8
                        if not math.isfinite(f) or not -(1<<(width-1))<=math.trunc(f)<(1<<(width-1)):
                            raise ValueError("unsupported exceptional FP conversion")
                        v=math.trunc(f)
                    elif name in ("FLOAT_EQUAL","FLOAT_NOTEQUAL","FLOAT_LESS","FLOAT_LESSEQUAL","FLOAT_NAN"):
                        import operator as o
                        v=(math.isnan(fp(0)) if name=="FLOAT_NAN" else
                           {"FLOAT_EQUAL":o.eq,"FLOAT_NOTEQUAL":o.ne,"FLOAT_LESS":o.lt,
                            "FLOAT_LESSEQUAL":o.le}[name](fp(0),fp(1)))
                    elif name in ("FLOAT_FLOAT2FLOAT","FLOAT_NEG","FLOAT_ABS"):
                        f=fp(0)
                        if name=="FLOAT_NEG":f=-f
                        if name=="FLOAT_ABS":f=abs(f)
                    else:
                        import operator as o
                        rhs=fp(1)
                        if name=="FLOAT_DIV" and rhs==0:raise ValueError("unsupported FP divide by zero")
                        f={"FLOAT_ADD":o.add,"FLOAT_SUB":o.sub,"FLOAT_MULT":o.mul,
                           "FLOAT_DIV":o.truediv}[name](fp(0),rhs)
                    if v is None:
                        size=op.output.size
                        if size not in formats:raise ValueError("unsupported FP result width")
                        try:v=int.from_bytes(struct.pack(formats[size],f),"little")
                        except OverflowError as exc:raise ValueError("unsupported FP overflow") from exc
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


    def _prepare_run(self,row,entry,abi,setup,output_size):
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
        self.steps=0
        return entry

