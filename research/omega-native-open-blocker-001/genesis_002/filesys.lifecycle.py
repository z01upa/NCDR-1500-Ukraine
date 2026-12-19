#!/usr/bin/env python3
"""Pinned FILESYS and FSDMGR startup/handle audit; no CE replies are supplied."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROM = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
RECOVERY = "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b"
VM = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
PINS = {
    "filesys.exe": "c86919a2925f1f687703cc255147371ec7ba3beb522555cbdd3346c6237b3187",
    "coredll.dll": "9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f",
    "fsdmgr.dll": "1fb5c179f2a020f4781e774d2e698b65dd2a7e6dd8dc9d77fee73c53457457aa",
    "cdfs.dll": "b0587883ebb45028a9fc535a1d4caa1f9bc83c080b1771cd226e12d86929646d",
    "nk.exe": "ff5d38464459792fda08ea3a7dc128316758823a90412abe13a7dcb0ddfefcf1",
}

def sha(b): return hashlib.sha256(b).hexdigest()
def hx(n): return f"0x{n:08x}"
def need(ok, label):
    if not ok:
        raise ValueError(label)

class Module:
    def __init__(self, image, toc, name, decode):
        self.name = name
        row = next(m for m in toc["modules"] if m["name"] == name)
        self.e32 = image.read(row["e32_va"], 100)
        n, _, self.entry_rva, self.base = struct.unpack_from("<HHII", self.e32)
        need(struct.unpack_from("<HH", self.e32, 12) == (2,12), f"{name}: E32 layout")
        self.entry = self.base + self.entry_rva
        self.sections = []
        executable = []
        for i in range(n):
            vs, rva, ps, ptr, _, flags = struct.unpack("<6I", image.read(row["o32_va"]+24*i, 24))
            if not vs:
                continue
            take = ps if flags & 0x2000 else min(ps, vs)
            raw = image.read(ptr, take) if take else b""
            b = decode(raw)[0] if flags & 0x2000 else raw
            need(len(b) <= vs, f"{name}: virtual section bounds")
            pair = (self.base + rva, b.ljust(vs, b"\0"))
            self.sections.append(pair)
            if flags & 0x20000000:
                executable.append(pair)
        need(len(executable) == 1, f"{name}: executable section count")
        self.start, self.text = executable[0]
        need(sha(self.text) == PINS[name] and self.start <= self.entry < self.start+len(self.text),
             f"{name}: executable section pin or E32 entry")

    def read(self, a, n):
        for lo, b in self.sections:
            if lo <= a <= lo+len(b)-n:
                return b[a-lo:a-lo+n]
        raise ValueError(f"{self.name}: unmapped {hx(a)}/{n}")

    def u(self, a, n=4): return int.from_bytes(self.read(a,n), "little")

    def nul(self, a, wide=False):
        step = 2 if wide else 1
        buf = bytearray()
        for i in range(128):
            c = self.read(a+i*step, step)
            if c == b"\0"*step:
                return buf.decode("utf-16le" if wide else "ascii")
            buf.extend(c)
        raise ValueError(f"{self.name}: no terminator at {hx(a)}")

    def lit(self, a, reg=None):
        op = self.u(a,2)
        need(op >> 12 == 0xD and (reg is None or (op>>8)&15 == reg),
             f"{self.name}: MOV.L @(disp,PC) at {hx(a)}")
        return self.u(((a+4)&~3) + 4*(op&255))

    def branch(self, a, code):
        need(self.u(a,2)>>8 == code, f"{self.name}: branch at {hx(a)}")
        return a+4+2*int.from_bytes(self.read(a,1), "little", signed=True)

    def exports(self):
        rva, size = struct.unpack_from("<II", self.e32, 28)
        need(size > 0, f"{self.name}: no exports")
        _,_,_,_,_,ordinal,nf,nn,tab,names,ords = struct.unpack("<IIHHIIIIIII",self.read(self.base+rva,40))
        need(0 < nn <= nf < 65536, f"{self.name}: invalid export counts")
        out = {}
        for i in range(nn):
            j = self.u(self.base+ords+2*i,2)
            need(j < nf, f"{self.name}: invalid export ordinal")
            name = self.nul(self.base+self.u(self.base+names+4*i))
            ptr = self.u(self.base+tab+4*j)
            need(not rva <= ptr < rva+size, f"{self.name}: unexpected export forwarding")
            out[name] = (ordinal+j,self.base+ptr)
        return out

    def import_at(self, a, library, expected):
        offset, size = struct.unpack_from("<II",self.e32,36)
        module, label, (ordinal, addr) = library
        for d in range(0,size,20):
            orig,stamp,chain,name,iat = struct.unpack("<5I",self.read(self.base+offset+d,20))
            if not any((orig,stamp,chain,name,iat)):
                break
            if self.nul(self.base+name).lower() != module:
                continue
            for i in range(256):
                val = self.u(self.base+orig+4*i)
                if not val:
                    break
                if self.base+iat+4*i != a:
                    continue
                found = val == (0x80000000|ordinal) if val & 0x80000000 else self.nul(self.base+val+2) == label
                need(found and addr == self.u(a) == expected, f"{self.name}: import/export mismatch {label}")
                return addr
        raise ValueError(f"{self.name}: no IAT at {hx(a)} for {label}")

def run(decoded, recovery, vm_file):
    need(sha((recovery/"recover_modules.py").read_bytes()) == RECOVERY, "decoder pin")
    need(vm_file.stem == "s4_field_291" and sha(vm_file.read_bytes()) == VM, "interpreter pin")
    sys.path[:0] = [str(recovery),str(vm_file.parent)]
    from recover_modules import Image, ce_blocks
    from s4_field_291 import VM as StockVM, SENTINEL
    image = Image(decoded)
    need(sha(image.b) == ROM, "addressed ROM pin")
    toc = next(x for x in image.meta["rom_candidates"] if x["nummods"]==154)
    f,c,d,s,n = (Module(image,toc,name,ce_blocks) for name in PINS)
    cf,df,sf = c.exports(),d.exports(),s.exports()

    def bind(m, a, label):
        need([m.u(a+i,2) for i in (2,4,6)] == [0x6002,0x402B,0x0009],f"{m.name}: thunk shape {label}")
        return m.import_at(m.lit(a,0),(c.name,label,cf[label]),cf[label][1])

    def token(label):
        va = cf[label][1]
        need([c.u(va+i,2) for i in (0,2,4)] == [0x9001,0x402B,0x0009],f"{label}: compact COREDLL thunk")
        return int.from_bytes(c.read(va+6,2),"little",signed=True)&0xffffffff

    need((f.entry_rva,f.entry,d.entry,f.lit(0x139C6,0)) == (0x39B4,0x139B4,0x861894,0x13568),
         "E32 entries and first FILESYS subroutine")
    lock = bind(f,f.lit(0x13578,0),"InitializeCriticalSection")
    need(f.lit(0x13576,4)==0x30A00 and lock==0x1FA99AC and c.u(0x1FA99CC,2)==0xFD65,
         "FILESYS COREDLL initialization")
    need(d.lit(0x8618A2,0)==0x86176C and d.lit(0x861784,4)==0x8640A0 and
         bind(d,d.lit(0x861782,0),"InitializeCriticalSection")==lock,
         "FSDMGR process-attach initialization")
    slot = (0xFFFFFE01-0xFFFFFD65)//2
    table = n.u(n.start + 0x824)-0x8c1e0000
    backend = n.u(n.start + table - 0x11000 + 4*slot)
    need((slot,table,backend)==(78,0x115DC,0x8C1FE568),"NK synchronization boundary slot")

    need(bind(f,f.lit(0x135D6,0),"CreateEventW")==0x1FA8B98 and
         bind(f,f.lit(0x135F4,0),"LoadLibraryW")==0x1FA8D74 and
         f.nul(f.lit(0x135F2,4),True)=="coredll.dll", "FILESYS startup imports")
    lookups = []
    for names, invoke, store in ((0x135FE,0x13600,0x13608),(0x1360E,0x13610,0x13618),
                                 (0x1361E,0x13620,0x13628),(0x1362E,0x13630,0x13638)):
        need(bind(f,f.lit(invoke,0),"GetProcAddressW")==0x1FA8D84,"FILESYS GetProcAddress binding")
        lookups.append((f.nul(f.lit(names,5),True),hx(f.lit(store))))
    need([r[0] for r in lookups]==["LocalAlloc","HeapAlloc","LocalFree","HeapFree"] and
         all(f.branch(a,0x89)==0x13660 for a in (0x1363E,0x13646,0x1364E,0x13656)) and
         f.branch(0x1365E,0x8B)==0x13666 and f.u(0x13660,2)==0xE000,
         "allocator lookup failure branches")

    need(f.lit(0x1378C,3)==f.lit(0x137A4,2)==0x2F5BC and f.u(0x137A6,2)==0x2242 and
         f.branch(0x13792,0x8B)==0x137B4 and f.u(0x137B0,2)==0x400B and
         f.lit(0x137B4,0)==0x163D4 and f.lit(0x137BA,0)==0x216E8 and
         bind(f,f.lit(0x137AE,0),"RegisterAPISet")==0x1FA9118,
         "W32A cached value precedes RegisterAPISet; no immediate register return test")
    need(f.nul(f.lit(0x216FA,4))=="W32H" and f.nul(f.lit(0x2170A,4))=="FFHN" and
         (f.lit(0x21718,5),f.lit(0x21720,5))==(0x80000007,0x80000008),
         "FILESYS separate local file/search-object sets")
    need(f.u(0x1101C+9*4)==0x124E8 and bind(f,f.lit(0x1266C,0),"AFS_CreateFileW")==0x1FA86E0 and
         f.u(0x1266E,2)==0x400B and bind(f,f.lit(0x1267E,0),"SetHandleOwner")==0x1FA90B4 and
         f.lit(0x1262C,0)==0x1E734, "W32A open dispatch and separate object-store route")

    tags = {}
    for tag, locs, count, handle, reg in (
        ("PFSD",(0x86178E,0x861790,0x861792,0x861794),17,0x864098,None),
        ("HFSD",(0x86179C,0x86179E,0x8617A0,0x8617A2),14,0x8640B8,0x8617AC),
        ("FFSD",(0x8617B4,0x8617B6,0x8617B8,0x8617BA),3,0x86409C,0x8617C4),
    ):
        a,b,e,call = locs
        need(d.nul(d.lit(a,4))==tag and d.u(call,2)==0x400B and d.u(call+2,2)==(0xE500|count),
             f"{tag}: FSDMGR API-set declaration")
        mt,st = d.lit(b,6),d.lit(e,7)
        tags[tag] = dict(count=count,call=hx(call),method_sha256=sha(d.read(mt,4*count)),
                         signature_sha256=sha(d.read(st,4*count)),handle_slot=hx(handle))
        if reg:
            arg=d.lit(reg,5)
            need(arg==(0x80000007 if tag=="HFSD" else 0x80000008),f"{tag}: RegisterAPISet argument")
            tags[tag]["register_arg"]=hx(arg)
    need(bind(d,d.lit(0x86178A,0),"CreateAPISet")==0x1FA8E8C and
         bind(d,d.lit(0x8617AA,0),"RegisterAPISet")==0x1FA9118,
         "FSDMGR kernel API-set imports")
    need(d.lit(0x862DB8,7)==0x86108C and d.lit(0x862DD2,7)==0x86119C and
         d.lit(0x862DA8,0)==d.lit(0x862DC8,0)==0x862934 and
         d.u(0x862972,2)==0x400B and d.u(0x86297A,2)==0x2802,
         "volume callback name resolution")
    need(d.u(0x862EEE,2)==0x400B and d.lit(0x862EEA,3)==0x864098 and
         bind(d,d.lit(0x862EE4,0),"RegisterAFS")==0x1FAB098,
         "volume registration through PFSD")
    need(sf["FSD_MountDisk"][1]==0x873894 and s.nul(s.lit(0x8738B2,5),True)=="CDROM" and
         s.u(0x8738B4,2)==0x400B and s.lit(0x8738AA,0)==0x874A94 and s.lit(0x874A94,0)==0x876054 and
         s.import_at(0x876054,(d.name,"FSDMGR_RegisterVolume",df["FSDMGR_RegisterVolume"]),0x862D70)==0x862D70,
         "CDFS named volume registration binding")
    need(s.u(0x874328,2)==0x400B and s.lit(0x874326,0)==0x874AC4 and s.lit(0x874AC4,0)==0x876064 and
         s.import_at(0x876064,(d.name,"FSDMGR_CreateFileHandle",df["FSDMGR_CreateFileHandle"]),0x862FF4)==0x862FF4,
         "CDFS file creation binding")
    need(d.lit(0x862FF8,0)==0x861DA4 and d.u(0x862FFC,2)==0xE701 and
         d.lit(0x861DF4,1)==0x8640B8 and d.lit(0x861DFA,3)==0x86409C and d.u(0x861E00,2)==0x400B and
         bind(d,d.lit(0x861DFE,0),"CreateAPIHandle")==0x1FA9120,"distinct file/search classes feed CreateAPIHandle")

    selectors=dict((name,token(name)) for name in ("CreateFileW","AFS_CreateFileW","ReadFile",
                                                    "SetFilePointer","CloseHandle","CreateAPIHandle"))
    need(tuple(selectors.values())==(0xFFFFD5EF,0xFFFFFE0D,0xFFFFEFFD,0xFFFFEFF7,0xFFFFFE01,0xFFFFF1FB),
         "client and handle selectors")
    need([divmod((0xFFFFFE01-selectors[x])//2,256) for x in ("CreateFileW","ReadFile","SetFilePointer")]
         ==[(20,9),(7,2),(7,5)],"dispatch class/method arithmetic")
    callbacks=[]
    for tag,k,name,target,width in (
        ("PFSD",6,"CreateFileW",0x862404,0x34),("HFSD",0,"CloseFile",0x862860,0x60),
        ("HFSD",2,"ReadFile",0x862484,0x68),("HFSD",5,"SetFilePointer",0x86260C,0x74),
        ("HFSD",12,"ReadFileWithSeek",0x8624EC,0x90),
    ):
        names,mt=(0x86108C,0x8610D0) if tag=="PFSD" else (0x86119C,0x8611D4)
        need(d.nul(d.u(names+4*k),True)==name and d.u(mt+4*k)==target and
             width==(0x1C if tag=="PFSD" else 0x60)+4*k,f"{tag} method {k}: name/slot mismatch")
        dest=sf["FSD_"+name][1]
        need(sf["cdfs_"+name][1]==dest,f"CDFS export alias {name}")
        callbacks.append(dict(tag=tag,method=k,name=name,fsdmgr_method=hx(target),
                              cdfs_export=hx(dest),driver_callback_offset=hx(width)))
    need([d.u(a,2) for a in (0x862454,0x862456,0x862876,0x86287E,
                            0x8624B0,0x8624C2,0x862626,0x862636)]
         ==[0x522D,0x420B,0xE060,0x410B,0xE068,0x410B,0xE074,0x410B],"callback offset evidence")

    def probe(m,label,entry,steps, *, trap=None, treg=None, r5=0, watch=()):
        mapped=sorted(m.sections+c.sections)
        need(all(lo+len(data)<=hi for (lo,data),(hi,_) in zip(mapped,mapped[1:])),"overlapping mapped sections")
        class Replay(StockVM):
            def read(self,a,n):
                for lo,b in mapped:
                    if lo <= a <= lo+len(b)-n:
                        return bytes(self.mem.get(a+i,x) for i,x in enumerate(b[a-lo:a-lo+n]))
                return super().read(a,n)
        vm=Replay(m.text)
        vm.base=m.start
        span=lambda mod: (mod.start,mod.start+len(mod.text)-8)
        changes=[]
        def observe(e):
            if e["kind"]=="WRITE":
                changes.append(dict(pc=e["pc"].lower(),address=hx(e["addr"]),size=e["size"],
                                    value=hx(e["value"])))
        try:
            vm.run(b"",entry=entry,abi=dict(r4=0,r5=r5,r6=0,r7=0),allowed=span(m),
                   allowed_extra=(span(c),),watch=watch,observer=observe,budget=220,output_size=0)
        except ValueError as exc:
            need(trap is not None and str(exc)==f"external control transfer {trap:08x}",f"{label}: {exc}")
        else:
            need(trap is None,f"{label}: unexpectedly returned")
        need(vm.steps==steps,f"{label}: changed point of termination ({vm.steps})")
        reg=vm.regs()
        row=dict(name=label,entry=hx(entry),steps=vm.steps,last_instruction=hx(vm.pc),
                 observed_module_writes=changes,returned=trap is None)
        if trap is not None:
            need(reg[treg]==trap,f"{label}: dispatch selector")
            row.update(trap=hx(trap),r4=hx(reg["r4"]),continuation_if_returned=hx(reg["PR"]))
            if treg=="r0":
                row.update(api_tag=m.nul(reg["r4"]),methods=reg["r5"],
                           method_table=hx(reg["r6"]),signature_table=hx(reg["r7"]))
        else:
            need(reg["PR"]==SENTINEL,f"{label}: non-sentinel return")
            row["return_value"]=hx(reg["r0"])
        return row

    fw=((0x2A000,0x30A18,"FILESYS data"),)
    dw=((0x864000,0x8640BC,"FSDMGR data"),)
    obs=[
        probe(f,"filesys_e32_entry",f.entry,36,trap=0xFFFFFD65,treg="r1",watch=fw),
        probe(d,"fsdmgr_process_attach_helper",0x86176C,29,trap=0xFFFFFD65,treg="r1",watch=dw),
        probe(f,"filesys_w32h_argument_control",0x216E8,19,trap=0xFFFFFDFD,treg="r0",watch=fw),
        probe(d,"fsdmgr_thread_attach_noop",d.entry,12,r5=2,watch=dw),
        probe(d,"fsdmgr_file_handle_no_volume",df["FSDMGR_CreateFileHandle"][1],31,watch=dw),
        probe(d,"fsdmgr_search_handle_no_volume",df["FSDMGR_CreateSearchHandle"][1],31,watch=dw),
    ]
    for o,va in zip(obs[:2],(0x30A00,0x8640A0)):
        w=[x for x in o["observed_module_writes"] if x["pc"].startswith("0x01fa")]
        need(o["r4"]==hx(va) and o["last_instruction"]==hx(0x1FA99BE) and
             o["continuation_if_returned"]==hx(0x1FA99C2) and
             [(x["address"],x["value"]) for x in w]==[(hx(va+i),hx(0)) for i in (0,4,12)],
             "initial synchronization object must still lack kernel result")
    need(obs[2]["api_tag"]=="W32H" and obs[2]["methods"]==14 and not obs[2]["observed_module_writes"],
         "W32H argument check")
    need([x["return_value"] for x in obs[3:]]==[hx(1),hx(0),hx(0)] and
         all(not x["observed_module_writes"] for x in obs[3:]),"negative controls")
    return dict(scope="execution prefixes and static ABI evidence only",rom_sha256=ROM,
                interpreter_sha256=VM,text_sha256=PINS,filesys_rva=hx(f.entry_rva),
                synchronization=dict(slot=slot,nk_backend_p1=hx(backend),allocator_callbacks=lookups),
                w32a=dict(namespace=20,open_method=9,entry=hx(0x124E8),cached_set_handle=hx(0x2F5BC),
                          cached_value_precedes_register=True,immediate_register_result_test=False,
                          alternate_fs_open=hx(0x1266E),separate_store_open=hx(0x1262E),
                          local_handle_tags=["W32H","FFHN"]),
                fsdmgr_api_sets=tags,driver_callbacks=callbacks,
                client_selectors={k:hx(v) for k,v in selectors.items()},native_controls=obs,
                static_cdfs=dict(volume_name="CDROM",mount_register_volume_call=hx(0x8738B4),
                                 fsdmgr_named_volume_register_afs_call=hx(0x862EEE),
                                 open_create_file_handle_call=hx(0x874328),fsdmgr_create_api_handle_call=hx(0x861E00)),
                live_session=False,api_sets_created=False,api_sets_registered=False,cdfs_volume_mounted=False,
                file_handle_obtained=False,native_read_or_close_completed=False,replies_injected=False,
                release="NO_GO")

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    for a in ("decoded","recovery","vm_file"):
        cli.add_argument(a,type=Path)
    a=cli.parse_args()
    print(json.dumps(run(a.decoded.resolve(),a.recovery.resolve(),a.vm_file.resolve()),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
