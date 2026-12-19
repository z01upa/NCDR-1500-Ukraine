"""Bounded unchanged Windows CE kernel bootstrap caller diagnostic.

Run only the straight-line native instructions reached at two real kernel
startup call sites through the first genuinely unmapped operand. No supplied
OS state, writable OS memory, handoff from a separate run, endpoint, ISO or
filesystem object. Do not use this program as a boot or service emulator.
"""
from __future__ import annotations
from argparse import ArgumentParser
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import runpy
from struct import pack, unpack_from

BASE="a3089824ad20ced023a7b29e815beea52d4ed284"
ROM="ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
MAP="e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738"
VM="9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
NK="ff5d38464459792fda08ea3a7dc128316758823a90412abe13a7dcb0ddfefcf1"
COREDLL="9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f"
RESTORE="90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b"
FILESYS_SHAPE="b8843cd0b354fa57417512409454134ddf9bb3668d8d45eff6e3a0cd55b8fe93"
HDR=0x8D2F66CC
HELPER=0x8C1FBD3C
CUT=0x8C1FBD5A
KERNEL_RAM_WORD=0x8D4FBA4C
VIRTUAL_ALLOC=0x8C2020A8
STACK_LO=0x00408000
STACK_HI=0x00409000

class ObservedBoundary(Exception):
    pass

def require(ok,d):
    if not ok: raise ValueError(d)

def dig(x): return sha256(x).hexdigest()
def hx(x): return f"0x{x:08X}"

def read_pin(path,want):
    x=path.read_bytes()
    require(dig(x)==want,f"wrong input: {path.name}")
    return x

def boot_prefix(repo,decoded,restored):
    research=repo/"research"
    path=research/"omega-native-open-blocker-001"
    native=path/"one_road/s4_field_291.py"
    read_pin(native,VM)
    shell=runpy.run_path(str(native))
    legacy=path/"genesis_002/filesys.lifecycle.py"
    read_pin(legacy,FILESYS_SHAPE)
    D=runpy.run_path(str(legacy))["Module"]
    recovery=research/"geometry_breakthrough/module_recovery_v13/recover_modules.py"
    read_pin(recovery,RESTORE)
    m=runpy.run_path(str(recovery))
    read_pin(decoded/"address_map.json",MAP)
    rom=m["Image"](decoded)
    require(dig(rom.b)==ROM,"addressed ROM identity")
    toc=next(r for r in rom.meta["rom_candidates"] if r["romhdr_va"]==HDR)
    require(toc["nummods"]==154 and rom.read(toc["signature_va"],4)==b"ECEC","ROMHDR")
    nk=D(rom,toc,"nk.exe",m["ce_blocks"])
    co=D(rom,toc,"coredll.dll",m["ce_blocks"])
    require(read_pin(restored/"nk.exe/section_0.bin",NK)==nk.text and
            read_pin(restored/"coredll.dll/section_0.bin",COREDLL)==co.text and
            version("pypcode")=="3.3.3", "restored bytes or interpreter")
    virtual_ordinal, virtual_api=co.exports()["VirtualAlloc"]
    require([co.u(virtual_api+i,2) for i in (0,2,4)]==[0x9001,0x402b,0x0009],
            "public VirtualAlloc thunk")
    svc=co.u(virtual_api+6,2)|0xFFFF0000
    slot=(0xFFFFFE01-svc)//2
    require((virtual_ordinal,virtual_api,svc,slot,nk.u(0x8C1F15DC+4*slot))==
            (524,0x01FA8D44,0xFFFFFDFB,3,VIRTUAL_ALLOC), "kernel allocator binding")

    # This is observation of the documented initial copy extent, not memory
    # seeded from it. With no actual early setup, the operand isn't mapped.
    count,table=unpack_from("<2I",rom.read(HDR+0x20,8))
    copy_src,copy_dst,copied,initialized=unpack_from("<4I",rom.read(table,16))
    require((count,copy_dst,copied,initialized)==(1,0x8D4F1C00,737,49124) and
            copy_dst+copied < KERNEL_RAM_WORD and KERNEL_RAM_WORD+4<=copy_dst+initialized,
            "reservation base isn't in ROMHDR zero-tail")
    require(nk.lit(0x8C1FBD50,0)==VIRTUAL_ALLOC and
            nk.lit(0x8C1FBD54,1)==KERNEL_RAM_WORD-12 and
            nk.u(CUT,2)==0x400B and nk.u(CUT+2,2)==0x5413,
            "unexpected stock first allocation operand")

    # Byte proof ties the incoming scheduler-record identity publication to
    # its distinct reader once a real kernel has built and selected threads.
    require(nk.lit(0x8C1F5426,8)==0x8C1FB744 and
            [nk.u(x,2) for x in (0x8C1F542E,0x8C1F5442,0x8C1F5444,0x8C1F5448)]
            ==[0x480B,0x6E03,0x50EF,0x1602] and
            nk.lit(0x8C1F5440,6)==0x8D4F1800 and
            co.u(0x01FA9A04,2)==0x6902 and
            (co.u(0x01FA9A02,2)>>12)==9 and
            co.u(0x01FA9A06+2*(co.u(0x01FA9A02,2)&255),2)==0x5808,
            "stock current-thread publication and consumer")
    require(nk.lit(0x8C1F5610,3)==0xFF000000 and nk.u(0x8C1F5622,2)==0x0038,
            "PTEH/PTEL installation proof")

    class Cold(shell["VM"]):
        def __init__(self):
            super().__init__(nk.text)
            self.base=nk.start
            self.trace=[]
            self.missing=None
        def _prepare_run(self,row,entry,abi,setup,output_size):
            require(not row and not abi and setup is None and not output_size and not self.mem,
                    "no runtime or buffer injection")
            for name,value in (("r15",STACK_HI),("PR",shell["SENTINEL"])):
                self.set(self.ctx.registers[name], value)
            self.steps=0
            return entry
        def put(self,a,d):
            require(STACK_LO<=a<=a+len(d)<=STACK_HI,"non-stack write blocked")
            return super().put(a,d)
        def read(self,a,n):
            if n==2 and a==self.pc:
                self.trace.append((a,self.regs()))
            try:
                return super().read(a,n)
            except ValueError:
                self.missing=(self.pc,a,n)
                raise ObservedBoundary from None

    witnesses={}
    for name,entry,call,worker,priority in (
        ("earlier_opaque_boot_worker",0x8C1FD8F4,0x8C1FD8FC,0x8C1FB2D0,1),
        ("filesys_boot_worker",0x8C1FD900,0x8C1FD906,0x8C1FCE64,3),
    ):
        def trial(stop):
            v=Cold()
            args=dict(entry=entry,allowed=(entry,call),
                      allowed_extra=((HELPER,CUT),),budget=40,output_size=0)
            if stop is not None: args["stop_at"]=stop
            try:
                v.run(b"",**args)
            except ObservedBoundary:
                require(stop is None and v.missing==(CUT,KERNEL_RAM_WORD,4),"unexpected read cut")
            else:
                require(stop is not None and v.missing is None,"unexpected return")
            require(all(STACK_LO<=a<STACK_HI for a in v.mem),"out-of-scratch effect")
            return v

        pre=trial(CUT)
        after=trial(None)
        require([a for a,_ in pre.trace]==[a for a,_ in after.trace][:-1] and
                after.trace[-1][0]==CUT,"exact native caller/delay-slot continuity")
        h=dict(after.trace)[HELPER]
        f=dict(after.trace)[CUT]
        require([h[x] for x in ("r4","r5","r6","PR")]==[worker,0,priority,call+4] and
                [f[x] for x in ("r0","r1","r5","r6","r7")]==
                [VIRTUAL_ALLOC,KERNEL_RAM_WORD-12,0x10000,0x202000,1],
                "native ABI values")
        require(all(a not in (VIRTUAL_ALLOC,0x8C1FBA50,worker) for a,_ in after.trace),
                "callee beyond natural read boundary executed")
        witnesses[name]=dict(entry=hx(entry),call=hx(call),helper=hx(HELPER),
            worker_entry=hx(worker),caller_r5_zero=True,caller_r6=priority,
            proposed_virtual_alloc_size=f["r5"],proposed_allocation_flags=hx(f["r6"]),
            proposed_protection=f["r7"],preallocation_target=hx(f["r0"]),
            target_executed=False,read_boundary_pc=hx(after.missing[0]),
            delay_slot_instruction_address=hx(CUT+2),
            missing_read_address=hx(after.missing[1]),missing_read_width=after.missing[2],
            halted_unit_count=after.steps,stack_bytes_written=len(after.mem),
            executed_pcs_sha256=dig(b"".join(pack("<I",a) for a,_ in after.trace)))
    return dict(schema="mf005-nk-boot-thread-prerequisites-v1",base_commit=BASE,
       release="NO_GO",observed_scope="isolated stock pre-allocation instructions only",
       inputs=dict(addressed_image_sha256=ROM,nk_text_sha256=NK,coredll_text_sha256=COREDLL,
                   vm_sha256=VM,restored_rom_map_sha256=MAP,pypcode="3.3.3"),
       cases=witnesses,
       stock_initializer_copy_description=dict(source=hx(copy_src),destination=hx(copy_dst),
          copied_bytes=copied,initialized_bytes=initialized,missing_operand_in_recorded_zero_tail=True,
          initializer_executed_in_this_experiment=False,initializer_state_supplied=False),
       pinned_allocator=dict(name="VirtualAlloc",public_va=hx(virtual_api),
          public_ordinal=virtual_ordinal,kernel_dispatch_slot=slot,backend=hx(VIRTUAL_ALLOC)),
       identity_publication_static_only=dict(scheduler_selection_target=hx(0x8C1FB744),
          thread_object_relative_source=hx(0x3C),publisher=hx(0x8C1F5448),
          p1_destination=hx(0x8D4F1808),client_alias=hx(0x5808),crt_consumer=hx(0x01FA9A04),
          tlb_instruction=hx(0x8C1F5622),live_value_observed=False),
       alloc_returned=False,thread_created=False,filesys_started=False,
       w32a_registered=False,provider_opened=False,media_read=False,
       hooks_or_system_response_injection=False)


def main():
    p=ArgumentParser(description=__doc__)
    for field in ("repo","decoded","restored"):
        p.add_argument(field,type=Path)
    a=p.parse_args()
    print(json.dumps(boot_prefix(a.repo,a.decoded,a.restored),sort_keys=True,indent=2))

if __name__=="__main__": main()
