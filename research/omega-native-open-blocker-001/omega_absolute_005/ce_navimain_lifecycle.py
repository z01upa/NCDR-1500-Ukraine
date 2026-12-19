"""Reproduce unchanged NaviMain cold-prefix frontiers with no emulated CE response.

This is an isolated SH-4 interpreter experiment, not the EXE loader, a valid
process slot, a WinCE session, or a demonstration of media or map access.
"""
from __future__ import annotations
from argparse import ArgumentParser
from importlib.metadata import version
import json
from pathlib import Path
import runpy
from struct import pack
from rom_dependency_inventory import BASE, ROM, COVERAGE, dig, modules_for, pin, require

INTERPRETER = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
ALLOWLIST = ("navimain.exe", "mfcce212.dll", "coredll.dll", "memmgr.dll", "commgr.dll", "ole32.dll")
STACK_LO, STACK_HI = 0x12000000,0x12001000

def hx(n): return f"0x{n:08X}"


class MissingOperand(Exception):
    pass


def run(repo, decoded, restored):
    script = repo/"research/omega-native-open-blocker-001/one_road/s4_field_291.py"
    pin(script,INTERPRETER)
    require(version("pypcode") == "3.3.3", "p-code decoder version")
    vmapi=runpy.run_path(str(script))
    modules,_=modules_for(decoded,restored)
    app=modules["navimain.exe"]
    require((app.entry, app.linkbase)==(0x1E24,0x10000), "stock entry coordinate")
    rva=lambda va: va-app.linkbase
    ua=lambda va,n=4: app.uint(rva(va),n)
    require(app.read(rva(0x12408),40)=="NaviMainServerEvent\0".encode("utf-16le"),
            "stock event name")
    constructor_table=[ua(a) for a in range(0x130B0,0x130D0,4)]
    constructors=[a for a in constructor_table if a]
    require(len(constructors)==7 and constructors[0]==0x11040 and constructors[1]==0x11094,
            "stock startup table")
    regions=sorted((m.linkbase+s.rva,s.data.ljust(s.size,b"\0"),s.flags,m.name.lower())
      for name in ALLOWLIST for m in [modules[name]] for s in m.sections if s.size)
    require(all(a+len(b)<=z for (a,b,_,_),(z,_,_,_) in zip(regions,regions[1:])),
            "nominal section overlap; do not flatten multiple ROM EXEs into one process")
    exec_regions=[(a,a+len(b)-8) for a,b,flags,_ in regions if flags&0x20000000]

    def code_read(v,a,n):
        for start,data,flags,name in regions:
            if start<=a and a+n<=start+len(data):
                return bytes(v.mem.get(a+i,c) for i,c in enumerate(data[a-start:a-start+n]))
        return None

    class AppPrefix(vmapi["VM"]):
        def __init__(self):
            super().__init__(b"")
            self.missing=None
            self.trace=[]
        def _prepare_run(self,row,entry,abi,setup,output_size):
            require(not row and not abi and setup is None and not output_size and not self.mem,
                    "no initial CE data, ID or successful status")
            for register,value in (("r15",STACK_HI),("PR",vmapi["SENTINEL"])):
                self.set(self.ctx.registers[register],value)
            self.steps=0
            return entry
        def read(self,a,n):
            if self.pc==a and n==2:
                self.trace.append(a)
            out=code_read(self,a,n)
            if out is not None:
                return out
            if STACK_LO<=a and a+n<=STACK_HI and all(a+i in self.mem for i in range(n)):
                return super().read(a,n)
            self.missing=(self.pc,a,n)
            raise MissingOperand
        def put(self,a,data):
            require(STACK_LO<=a and a+len(data)<=STACK_HI or any(
                start<=a and a+len(data)<=start+len(b) and flags&0x80000000
                for start,b,flags,_ in regions), "observed non-data/non-stack store")
            super().put(a,data)

    def cold(entry,*,stop=None,excluded=None):
        v=AppPrefix()
        accepted=[(a,b) for a,b in exec_regions if excluded is None or not a<=excluded<=b]
        args=dict(entry=entry,allowed=accepted[0],allowed_extra=accepted[1:],
              budget=1000,output_size=0)
        if stop is not None:
            args["stop_at"]=stop
        external=None
        try:
            v.run(b"",**args)
        except MissingOperand:
            require(stop is None and excluded is None, "unexpected negative-control data read")
        except ValueError as e:
            if excluded is None or not str(e).startswith("external control transfer "):
                raise
            external=int(str(e).split()[-1],16)
        else:
            require(stop is not None and excluded is None,"stock path unexpectedly returned")
        return v,external

    # Normal entry and two independent diagnostic prefixes; the latter are
    # not a continuation (they do not skip any missing call to count a gate).
    specs=(
      ("linker_e32_startup",0x11E24,214,(0x01FA9A04,0x5808,4),[0x11CD4,0x11040,0x11000,0x01B818DC]),
      ("local_app_body_only",0x113F8,88,(0x0001145E,0x580C,4),[0x01B81374]),
      ("local_event_name_constructor_only",0x110A8,206,(0x01FA9A04,0x5808,4),[0x01B818DC]),
    )
    observations={}
    not_executed=(0x114BE,0x114D2,0x11612,0x1161C,0x1169C,0x116AE,0x116E4)
    for label,entry,steps,expected,landmarks in specs:
        v,external=cold(entry)
        stop,_=cold(entry,stop=expected[0])
        require(v.steps==steps and external is None and v.missing==expected and
                v.trace==stop.trace+[expected[0]] and all(pc in v.trace for pc in landmarks)
                and not set(v.trace).intersection(not_executed),
                f"{label}: unexpected startup provenance")
        observations[label]=dict(entry=hx(entry), units=v.steps, failed_read_pc=hx(expected[0]),
              failed_read_address=hx(expected[1]),failed_read_width=expected[2],
              executed_pcs_sha256=dig(b"".join(pack("<I",address) for address in v.trace)),
              explicit_pre_read_trace_matches=True,
              executed_modules=sorted({name for a,data,_,name in regions
                    if any(a<=pc<a+len(data) for pc in v.trace)}),
              reached_landmarks=[hx(pc) for pc in landmarks],
              event_created=False,com_initialized=False,provider_opened=False)
    missing_library,external=cold(0x11E24,excluded=0x01B818DC)
    require(external==0x01B818DC and missing_library.missing is None and 0x01B818DC not in missing_library.trace,
            "omitted MFC code must stop as a different failure")

    def literal_at(insn):
        instr=ua(insn,2)
        require(instr>>12==0xD,"expected SH MOV.L PC literal")
        literal=((insn+4)&~3)+4*(instr&0xff)
        return ua(literal)

    api_specs=((0x114B4,0x114BE,0x11B04,0x13028,"CreateFileMappingW","coredll.dll"),
             (0x114C8,0x114D2,0x11AEC,0x13020,"MapViewOfFile","coredll.dll"),
             (0x1160C,0x11612,0x11B28,0x13034,"CreateEventW","coredll.dll"),
             (0x1161A,0x1161C,0x11AF8,0x13024,"EventModify","coredll.dll"),
             (0x1168A,0x1169C,0x11E6C,0x130A8,"CoInitializeEx","ole32.dll"))
    static=[]
    for load,pc,thunk,slot,name,lib in api_specs:
        d=modules[lib]
        require(ua(pc,2)==0x400B and literal_at(load)==thunk and literal_at(thunk)==slot
                and [ua(thunk+i,2) for i in (2,4,6)]==[0x6002,0x402B,9]
                and ua(slot)==d.exports[d.symbols[name]]["link_va"], "stock import lineage")
        static.append(dict(pc=hx(pc),name=name,slot=hx(slot),export=hx(ua(slot)),
                           executed=False))

    return dict(schema="mf005-navimain-cold-lifecycle-v1",base_commit=BASE,release="NO_GO",
       inputs=dict(addressed_image_sha256=ROM,address_map_sha256=COVERAGE,interpreter_sha256=INTERPRETER,
              pypcode="3.3.3"), observations=observations,
       startup_constructors=[hx(addr) for addr in constructors],
       static_only_app_path=static, static_app_body=hx(0x113F8),
       event_name="NaviMainServerEvent", event_name_pointer=hx(0x12408),
       isolated_launch_has_no_loader_process_state=True,
       negative_no_mfc_native_body=dict(external_target=hx(external),units=missing_library.steps,
              stopped_before_target=True),
       actual_process_start=False, w32a_registered=False,
       physical_media_read=False, hooks_or_system_response_injection=False)


def main():
    p=ArgumentParser(description=__doc__)
    for f in ("repo","decoded","restored"):
        p.add_argument(f,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.repo,a.decoded,a.restored),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
