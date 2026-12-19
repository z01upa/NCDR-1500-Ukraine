#!/usr/bin/env python3
"""Fail-closed static stock startup walk: no MMIO, execution, or fabricated data."""
from argparse import ArgumentParser
from bisect import bisect_right
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import re
import struct


PINS = {
    "transport": "d5a626f03cd1ef945d699b17332d57acf8f7c6fd7bbe765fbbcc771e14d90847",
    "addressed": "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906",
    "coverage": "e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738",
}
HEX = lambda n:f"0x{n:08X}"
MASK = 0x1FFFFFFF
BSC_P4 = (0xFF800000, 0xFF800028)
SDMR = (0xFF900000, 0xFF980000)
REGS = {0xFFC0000C:"WTCSR", 0xFFC00008:"WTCNT", 0xFF00001C:"CCR", 0xFFD80000:"TOCR"}


def ensure(ok, message):
    if not ok:
        raise ValueError(message)


class Stock:
    def __init__(self, path, metadata):
        self.image = path
        self.start = metadata['base']
        self.end = metadata['end']
        ensure(self.start + len(self.image) == self.end,"addressed span")
        self.regions = metadata['regions']
        self.starts = [x['start'] for x in self.regions]

    def covered(self, phys, n):
        a = phys | 0x80000000
        i = bisect_right(self.starts,a)-1
        return i>=0 and self.regions[i]['present'] and a+n<=self.regions[i]['end']

    def r(self, a, n):
        ensure(0x80000000<=a<0xC0000000 and self.covered(a & MASK,n),f"absent ROM at {HEX(a)}")
        i = ((a & MASK)|0x80000000)-self.start
        return self.image[i:i+n]

    def u(self, a, n=4):
        return int.from_bytes(self.r(a,n),"little")


def prefix(stock, ctx, pc):
    """Infer constant straight-line operands; stop before first data-RAM store."""
    trace, stores, transfer = [],[],[]
    mem = {}
    call = None

    def reg(n):
        ensure(n in mem,f"unresolved handoff register {n} at {HEX(pc)}")
        return mem[n]

    def assign(name,v):
        mem[name] = v & 0xFFFFFFFF

    for _ in range(100):
        item, = ctx.disassemble(stock.r(pc,2),pc).instructions
        op,b = item.mnem,item.body
        fields = [s.strip() for s in b.split(",")]
        row = dict(pc=HEX(pc),op=op)
        next_pc = pc+2 if call is None else call
        if call is not None:
            row["delay_slot"] = True
            call = None
        if op == "nop":
            pass
        elif op == "mova":
            src,dst=fields
            assign(dst,int(src,16)); row.update(reg=dst,value=HEX(reg(dst)))
        elif op in ("mov.w","mov.l") and fields[0].startswith("0x"):
            src,dst=fields; n=2 if op=="mov.w" else 4
            assign(dst,int.from_bytes(stock.r(int(src,16),n),"little",signed=n==2))
            row.update(source_literal=src,reg=dst,value=HEX(reg(dst)))
        elif op=="mov" and fields[0].startswith("#"):
            src,dst=fields; assign(dst,int(src[1:],0)); row.update(reg=dst,value=HEX(reg(dst)))
        elif op=="or":
            src,dst=fields; assign(dst,reg(src)|reg(dst)); row.update(reg=dst,value=HEX(reg(dst)))
        elif op=="ldc":
            src,dst=fields
            val = reg(src)
            if dst=="SR" and ("SR" not in mem or (mem["SR"]^val)&0x20000000):
                # If the register bank can switch, conservatively forget banked general registers.
                for j in range(8):
                    mem.pop(f"r{j}",None)
            assign(dst,val); row.update(reg=dst,value=HEX(val))
        elif op in ("jmp","jsr"):
            ensure(call is None and not row.get("delay_slot"),"new delayed control form")
            (src,)=fields; ensure(src[0]=="@","nonregister jump")
            call=reg(src[1:]); row["target"]=HEX(call)
            transfer.append(dict(pc=HEX(pc),target=HEX(call),next_exec_is_delay_slot=True))
        elif op in ("mov.b","mov.w","mov.l"):
            src,dst=fields
            n={"mov.b":1,"mov.w":2,"mov.l":4}[op]
            dstm=re.fullmatch(r"@(-)?(r[0-9]+)",dst)
            ensure(dstm,"unexpected store form")
            a=reg(dstm[2])-(n if dstm[1] else 0)
            ensure(a>=0,"stack underflow")
            v=reg(src)&((1<<(n*8))-1)
            stores.append(dict(pc=HEX(pc),address=HEX(a),width=n,value=HEX(v)))
            row.update(address=HEX(a),width=n)
            if 0xC000000 <= a&MASK < 0x10000000 and 0x80000000 <= a < 0xC0000000:
                trace.append(row)
                ensure(dstm[1] and dstm[2]=="r15","first ordinary RAM use is not stack")
                return trace,stores,transfer,mem
            ensure(a>=0xE0000000,"unclassified first store")
            # No memory writes are performed/returned. Continue the static intent walk.
        else:
            raise ValueError(f"unknown static instruction {op} at {HEX(pc)}")
        trace.append(row)
        pc=next_pc
    raise ValueError("static startup bound exhausted")


def instruction(stock, ctx, address):
    i,=ctx.disassemble(stock.r(address,2),address).instructions
    return (i.mnem,i.body)


def bind_probe(stock,ctx,pc,fmt,suffix):
    op,b=instruction(stock,ctx,pc)
    ensure(op==fmt and b.endswith(suffix),f"disassembly anchor at {HEX(pc)}")
    return b


def walk(nk_path,image_path,coverage_path):
    import pypcode
    ensure(version("pypcode")=="3.3.3","pinned disassembler release")
    raw={}
    for k,p in zip(PINS,(nk_path,image_path,coverage_path)):
        raw[k]=p.read_bytes()
        ensure(sha256(raw[k]).hexdigest()==PINS[k],f"wrong {k} file")
    stock=Stock(raw["addressed"],json.loads(raw["coverage"]))
    ctx=pypcode.Context("SuperH4:LE:32:default")
    last=raw["transport"][-16:]
    tag,hdr,addr,entry,checksum=struct.unpack("<2sH3I",last)
    ensure((tag,hdr,addr,checksum)==(b"CE",175,0,0) and entry==0x8C1F0004,"unexpected end record")
    trace,stores,transfers,state=prefix(stock,ctx,entry)
    ensure([int(x["address"],16) for x in stores]==[0xFFC0000C,0xFFC0000C,
            0xFFC00008,0xFF00001C,0xFFD80000,0xAD4F17DC],"unexpected prefix targets")
    ensure(stores[-1]["value"]=="0xB1800000" and state["VBR"]==0x8C1F5180,
           "first stored register is not the expected literal")
    for x in stores:
        a=int(x["address"],16)
        if a in REGS:
            x["register"]=REGS[a]
    ensure(not any(any(a<=int(x["address"],16)<b for a,b in (BSC_P4,SDMR)) for x in stores),
           "unexpected BSC/SDMR setup in prefix")
    romhdr=stock.u(0x8C1F0044)
    ensure(romhdr==stock.u(0x8C1F222C) and stock.u(0x8C1F0040)==0x43454345,"ROMHDR anchor changed")
    physfirst,physlast=stock.u(romhdr+8),stock.u(romhdr+12)
    ram_start,ram_free,ram_end=(stock.u(romhdr+n) for n in (20,24,28))
    ensure((physfirst,physlast,ram_start,ram_free,ram_end)==
           (0x8C1F0000,0x8D2FBE24,0x8D4F0000,0x8D4FE000,0x90000000),"ROMHDR span")
    sp=int(stores[-1]["address"],16)
    ensure((physfirst&MASK)<(physlast&MASK)<(ram_start&MASK)<(sp&MASK)<(ram_free&MASK)<(ram_end&MASK),
           "transport vs kernel work RAM ranges")
    ensure(all((a&MASK)>>26==3 for a in (physfirst,physlast-1,ram_start,ram_free,ram_end-1,sp)),
           "not all Area 3")
    ensure(not stock.covered(sp&MASK,4) and not stock.covered(0,2),"unsupported loader or stack assumptions")

    # Only one absolute MCR P4 literal in the pinned decoded bytes. Check its code
    # refs where stock saves/restores state over sleep, without claiming absence
    # of computed addresses elsewhere.
    rawmcr=struct.pack("<I",0xFF800014)
    ensure(stock.image.count(rawmcr)==1,"expected exact MCR literal count")
    mcr_literal=stock.start+stock.image.index(rawmcr)
    ensure(mcr_literal==0x8C1F3E84,"MCR literal address")
    observed={}
    for pc,op,tail in [(0x8C1F3E06,"mov.l",",r0"),(0x8C1F3E08,"mov.l","@r0,r1"),
            (0x8C1F3E0A,"mov.l","r1,@-r15"),(0x8C1F3E0C,"mov.l",",r2"),
            (0x8C1F3E0E,"or","r2,r1"),(0x8C1F3E10,"mov.l","r1,@r0"),
            (0x8C1F3E2A,"sleep",""),(0x8C1F3E2C,"mov.l",",r0"),
            (0x8C1F3E2E,"mov.l","@r15+,r1"),(0x8C1F3E30,"mov.l","r1,@r0")]:
        observed[HEX(pc)]=[op,bind_probe(stock,ctx,pc,op,tail)]
    ensure(observed["0x8C1F3E06"][1].startswith("0x8c1f3e84") and
           observed["0x8C1F3E2C"][1].startswith("0x8c1f3e84") and
           stock.u(0x8C1F3E88)==6,"MCR dataflow changed")

    # Missing pre-image RAM parameter block; this probes stock's cold-path
    # check and statically binds both outcomes, without supplying a value.
    ensure(stock.u(0x8C1F4ADC)==int.from_bytes(b"TOBE","little") and stock.u(0x8C1F4AE0)==0xAC150000,
           "Ethernet debug record anchors")
    start=0xAC150200
    for a in range(0xAC150200,0xAC150248):
        ensure(not stock.covered(a&MASK,1),"debug record unexpectedly covered")
    witness={}
    for a,op,tail in [(0x8C1F49CE,"add","r3,r8"),(0x8C1F49F6,"cmp/eq","r1,r4"),
        (0x8C1F49F8,"bt","0x8c1f49fe"),(0x8C1F49FA,"bra","0x8c1f4c48"),
        (0x8C1F4C30,"mov.b","r1,@r8"),(0x8C1F4C36,"mov.b","r0,@(0x1,r8)"),
        (0x8C1F4C3E,"mov.b","r0,@(0x2,r8)"),(0x8C1F4C42,"mov.b","r0,@(0x3,r8)"),
        (0x8C1F4C4C,"tst","r3,r3")]:
        witness[HEX(a)]=[op,bind_probe(stock,ctx,a,op,tail)]
    ensure(b"Ethernet bootloader present" in stock.r(0x8C1F13A8,48) and
           b"Magic Number invalid" in stock.r(0x8C1F1554,39),"debug label proof")
    ensure(stock.u(0x8C1F4C84)==0x8D4F1F04,"existing debug mode flag anchor")
    debug = dict(scope="optional Ethernet debug handoff record / absence path exists; producer unproven",
        before_MMU=True, memory_parameter_virtual=HEX(start), memory_parameter_physical=HEX(start&MASK),
        checked_extent_start=HEX(start&MASK), checked_extent_end_exclusive=HEX(0xAC150248&MASK),
        covered_by_transport=False,
        first_read_pcs=["0x8C1F49D8","0x8C1F49DC","0x8C1F49E0","0x8C1F49E4"],
        stock_magic="TOBE", marker_test_sites=witness, marker_cleared_along_matching_path=True,
        invalid_marker_does_not_enter_same_initialization_path=True,
        default_or_initial_marker=None, unsupported_claim="required Ethernet bootloader for FILESYS")
    return dict(scope="static opcode and addressed-extent proof only; no MMIO or ROM execution",
        pins=PINS, reset_pc="0xA0000000", reset_phys="0x00000000", reset_bytes_present=False,
        candidate_handoff=HEX(entry), candidate_handoff_fetched_from_area=3, actual_handoff_proved=False,
        embedded_image_physical_bounds=[HEX(physfirst&MASK),HEX(physlast&MASK)],
        romhdr_expected_area3_ram=[HEX(ram_start&MASK),HEX(ram_free&MASK),HEX(ram_end&MASK)],
        romhdr_ram_slots=[20,24,28], romhdr_pointer=HEX(romhdr),
        first_stack_store_physical=HEX(sp&MASK), first_stack_store_in_transport=False,
        first_prefix_BSC_or_SDMR_setup=False, first_prefix_values_resolved_from_image=True,
        VBR_before_first_stack=HEX(state["VBR"]), prefix_control_edges=transfers, prefix_static_intents=stores,
        prefix_disassembly=trace,
        mcr=dict(exact_P4_literal_count=1,literal=HEX(mcr_literal),save_set_sleep_restore=observed,
                 cold_SDRAM_initialization_proved=False),
        optional_debug_parameters=debug, authentic_Windows_CE_boot=False)


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for x in ("nk","image","coverage"):
        p.add_argument(x,type=Path)
    a=p.parse_args()
    print(json.dumps(walk(a.nk,a.image,a.coverage),indent=2,sort_keys=True))
