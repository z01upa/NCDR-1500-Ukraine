#!/usr/bin/env python3
"""Pinned, offline CE ABI and early shell controls. No processes, transport, or media I/O."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from struct import pack, unpack_from
import json
import runpy
import sys

IMAGE = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
DECODER = "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b"
REGISTRY = "c730f04e802e4fdae9d47aca02317e8e62709bcfdf9218a23fc57a89c17ac24f"
INTERPRETER = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
BASE = 0x8C1F0000
HDR = 0x8D2F66CC
NMODULES = 154
PINS = {
    "coredll.dll": "9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f",
    "nk.exe": "ff5d38464459792fda08ea3a7dc128316758823a90412abe13a7dcb0ddfefcf1",
    "shell.exe": "8ae253d66689fad3d451129ca9717e96d4b7c9b2a610ba161a5d28a9cf537506",
    "filesys.exe": "c86919a2925f1f687703cc255147371ec7ba3beb522555cbdd3346c6237b3187",
}
LAYERS = (
    "filesys.exe", "device.exe", "atapi.dll", "cdfs.dll", "fsdmgr.dll",
    "shell.exe", "lk1_logo.exe", "comp.exe", "navimain.exe", "navigationrem.dll",
    "rm_handler.dll", "navidb.dll", "gwes.exe",
)

def h(data):
    return sha256(data).hexdigest()

def need(test, reason):
    if not test:
        raise ValueError(reason)

def hx(n):
    return f"0x{n:08x}"

def read_z(reader, a, encoding="ascii"):
    step = 2 if encoding == "utf-16le" else 1
    b = bytearray()
    for p in range(a, a + 512, step):
        t = reader(p, step)
        if t == bytes(step):
            return b.decode(encoding)
        b += t
    raise ValueError(f"unterminated string {hx(a)}")

class ROM:
    def __init__(self, data, expand):
        self.data = data
        self.expand = expand
        self.headers, self.cache = {}, {}
        need(h(data) == IMAGE, "wrong addressed image")
        need(self.read(BASE + 0x40, 8) == b"ECEC" + pack("<I", HDR), "ROM signature")
        self.nmods = self.num(HDR + 16, 4)
        self.nfiles = self.num(HDR + 48, 4)
        need((self.nmods, self.nfiles) == (NMODULES, 619), "ROM table dimensions")
        for i in range(self.nmods):
            off = HDR + 84 + 32*i
            name_p, e32_p, o32_p, load_p = unpack_from("<4I", self.read(off+16, 16))
            name = read_z(self.read, name_p).lower()
            need(name not in self.headers, "ROM module duplicate")
            e = self.read(e32_p, 100)
            n, flags, entry, link, maj, minor, _, vs, subsystem = unpack_from("<HHIIHHIIH", e)
            need(0 < n <= 32, "section table size")
            dirs = tuple(unpack_from("<2I", e, 28+8*k) for k in range(9))
            self.headers[name] = dict(n=n, flags=flags, entry=entry, link=link, version=(maj, minor),
                                      subsystem=subsystem, size=vs, dirs=dirs, o32=o32_p, load=load_p)

    def read(self, a, n):
        p = a - BASE
        need(n >= 0 and 0 <= p <= len(self.data)-n, f"outside image {hx(a)}")
        return self.data[p:p+n]

    def num(self, a, n, signed=False):
        return int.from_bytes(self.read(a, n), "little", signed=signed)

    def mod(self, name):
        if name not in self.cache:
            self.cache[name] = Module(self, name)
        return self.cache[name]

    def fdf(self):
        begin = HDR + 84 + 32*self.nmods
        found = []
        for i in range(self.nfiles):
            attr, _, _, size, stored, name_p, pos = unpack_from("<7I", self.read(begin+28*i,28))
            if read_z(self.read, name_p).casefold() == "default.fdf":
                b = self.read(pos, stored)
                found.append(self.expand(b)[0] if attr & 0x800 else b)
                need(len(found[-1]) == size, "default FDF length")
        need(len(found) == 1, "default FDF file row")
        return found[0]

class Module:
    def __init__(self, image, name):
        self.name, self.header = name, image.headers[name]
        self.link, self.dirs = self.header["link"], self.header["dirs"]
        self.sections = []
        for j in range(self.header["n"]):
            vs, rva, ps, start, _, flags = unpack_from(
                "<6I", image.read(self.header["o32"]+24*j, 24))
            buf = b""
            if vs and ps:
                raw = image.read(start, ps if flags & 0x2000 else min(ps,vs))
                buf = image.expand(raw)[0][:vs] if flags & 0x2000 else raw
            need(rva + vs <= self.header["size"] and len(buf) <= vs, "section extent")
            self.sections.append((rva, vs, flags, buf))
        if name in PINS:
            need(h(self.sections[0][3]) == PINS[name], "stock section pin")
        self._exports = None
        self._imports = None

    def read(self, rva, n):
        for start, _, _, buf in self.sections:
            p = rva-start
            if 0 <= p <= len(buf)-n:
                return buf[p:p+n]
        raise ValueError(f"{self.name}: unbacked RVA {hx(rva)}")

    def u(self, va, n=4, signed=False):
        return int.from_bytes(self.read(va-self.link, n), "little", signed=signed)

    def modules(self):
        # PE import descriptors and original vs. already-bound thunks, never patched.
        if self._imports is not None:
            return self._imports
        d, sz = self.dirs[1]
        out = []
        if d:
            need(sz % 20 == 0, "import descriptor alignment")
            for p in range(d, d+sz, 20):
                oft,t,c,np,ft = unpack_from("<5I", self.read(p,20))
                if not any((oft,t,c,np,ft)):
                    break
                need(oft and ft, "original and bound thunks expected")
                rows = []
                for j in range(2048):
                    val = self.u(self.link+oft+4*j)
                    if not val:
                        break
                    symbol = val & 0xffff if val & 0x80000000 else read_z(self.read,val+2)
                    rows.append((symbol, self.link+ft+4*j, self.u(self.link+ft+4*j)))
                else:
                    raise ValueError("unterminated import thunk table")
                out.append((read_z(self.read,np).lower(),rows))
            else:
                raise ValueError("unterminated import descriptor table")
        self._imports = out
        return out

    def exp(self):
        if self._exports is not None:
            return self._exports
        d, _ = self.dirs[0]
        out = {}
        if d:
            _, _, _, _, _, base, nf, nn, fp, np, op = unpack_from("<IIHH7I",self.read(d,40))
            need(0 <= nn <= nf < 65536, "export bounds")
            for i in range(nf):
                ptr = self.u(self.link+fp+4*i)
                if ptr:
                    out[base+i] = (None, self.link+ptr)
            for j in range(nn):
                o = base+self.u(self.link+op+2*j,2)
                ptr = self.u(self.link+np+4*j)
                name = read_z(self.read,ptr)
                need(o in out, "named export missing backing entry")
                out[o] = (name, out[o][1])
        self._exports = out
        return out

def link_evidence(rom):
    linked, sel = {}, {}
    gui_import_set = {
        "PostMessageW", "GetMessageW", "DispatchMessageW", "CreateWindowExW",
        "RegisterClassW", "ShowWindow", "SendMessageW", "PeekMessageW", "GetDC",
    }
    early_shell = {"PPSHRestart","U_ropen","U_rread","U_rwrite","U_rclose",
                   "LoadLibraryW","GetProcAddressW","CreateProcessW"}
    for name in LAYERS:
        mod = rom.mod(name)
        proof = {}
        for dep, rows in mod.modules():
            table = rom.mod(dep).exp()
            by_name = {label:addr for label,addr in table.values() if label}
            n = sum((table[sym][1] if isinstance(sym,int) else by_name[sym]) == bound
                    for sym, _, bound in rows)
            need(n == len(rows), f"unexpected binding for {name}->{dep}")
            proof[dep] = n
            if dep == "coredll.dll":
                sel[name] = {table[o][0]:dict(ordinal=o, iat=hx(a), target=hx(b))
                             for o,a,b in rows if isinstance(o,int) and
                             table[o][0] in gui_import_set.union(
                                 early_shell if name=="shell.exe" else set())}
        linked[name] = dict(flags=f"0x{mod.header['flags']:04x}",
                            reloc_directory=list(mod.dirs[5]),
                            exact_bound_thunks=proof)
    plain = rom.mod("filesys.exe")
    need(sum(linked["filesys.exe"]["exact_bound_thunks"].values())==131 and
         plain.header["flags"]&1 and plain.dirs[5]==(0,0) and
         sel["filesys.exe"]["PostMessageW"]==dict(ordinal=865,iat="0x0002a008",target="0x01fa9200"),
         "FILESYS binding control")
    # Verify the entire two-indirection chain at the five observed call sites.
    def literal(va):
        word = plain.u(va,2)
        need(word >> 12 == 0xd, "expected PC-relative longword load")
        return plain.u(((va+4)&~3)+4*(word&255))
    sites = (
        (0x11714,0x11716,0x1170e), (0x11778,0x1177a,0x11772),
        (0x27b68,0x27b76,0x27b74), (0x27bdc,0x27be4,0x27be2),
        (0x27bfc,0x27c00,None),
    )
    post_calls = []
    for source, call, msg in sites:
        need(literal(source) == 0x28814 and plain.u(call,2)==0x400b and
             literal(0x28814)==0x2a008 and plain.u(0x28816,2)==0x6002 and
             plain.u(0x28818,2)==0x402b and plain.u(0x2a008)==0x1fa9200,
             "PostMessageW instruction chain")
        if msg is not None:
            op=plain.u(msg,2)
            need(op>>8==0x95, "expected literal message number")
            num=plain.u(msg+4+2*(op&255),2)
        else:
            num=None
        post_calls.append(dict(call_pc=hx(call),literal_site=hx(source),message_constant=(hx(num) if num is not None else None)))
    return dict(module_iat_compatibility=linked, selected_coredll_imports=sel,
                filesys_postmessage_calls=post_calls,
                cross_release_binary_compatibility_established=False,
                note="All counts are bound RVA+link comparisons in one ROM, not dynamic dispatch.")

def boot_graph(rom, parse_init):
    raw=rom.fdf()
    baseline=parse_init(raw)["init"]
    need(all(item["program"].lower() in rom.headers for item in baseline), "missing ROM launch target")
    graph={i["id"]: set(i["requires"]) for i in baseline}
    need(all(s <= graph.keys() for s in graph.values()), "unknown dependency")
    def closure(unavailable):
        reached=set()
        for _ in graph:
            reached |= {k for k,v in graph.items() if k not in unavailable and v <= reached}
        return sorted(reached)
    need(closure(set()) == sorted(graph) and closure({30}) == [10,20], "static startup graph")
    return dict(default_fdf_sha256=h(raw), recorded_nodes=baseline,
                graph_only_all=closure(set()), graph_only_without_gwes30=closure({30}),
                graph_only_without_gwes30_excluded=sorted(graph.keys()-set(closure({30}))),
                filesys_is_listed=any(i["program"].lower()=="filesys.exe" for i in baseline),
                navi_main_is_listed=any(i["program"].lower()=="navimain.exe" for i in baseline),
                changed_registry=False, launched=False)

def use_vm(VM, sentinel, stock, entry, outsize, target, fill, init_size=False,
           branch=None):
    code_rva,_,_,code=stock.sections[0]
    v=VM(code)
    v.base=stock.link+code_rva
    guard=8
    frame=bytearray([fill])*(outsize+2*guard)
    if init_size:
        frame[guard:guard+4]=pack("<I",outsize)
    modified=[]
    def setup(v):
        v.put(target-guard,frame)
    def recorder(e):
        if e["kind"]=="WRITE":
            modified.append((e["addr"]-target,e["size"],e["pc"].lower()))
    try:
        v.run(b"",entry=entry,abi={"r4":target,"PR":sentinel},setup=setup,
              allowed=(entry,entry+0x38),budget=48,output_size=0,stop_at=sentinel,
              watch=((target-guard,target+outsize+guard,"guarded_output"),),observer=recorder)
    except ValueError as exc:
        need(branch is not None and str(exc)==f"external control transfer {branch:08x}",
             f"wrong cut {exc}")
    else:
        need(branch is None, "unmapped dispatch unexpectedly returned")
    output=bytes(v.mem[target-guard+i] for i in range(len(frame)))
    need(output[:guard]==frame[:guard] and output[-guard:]==frame[-guard:],
         "guard write")
    return output[guard:-guard],bytes(frame[guard:-guard]),dict(
        entry=hx(entry),steps=v.steps,return_r0=(v.regs()["r0"] if branch is None else None),
        dispatch_boundary=hx(branch) if branch is not None else None,
        stores=[dict(relative_offset=o,size=s,pc=a) for o,s,a in modified],
        guard_unchanged=True,output_sha256=h(output[guard:-guard]))

def native_abi(rom, VM, sentinel):
    core,nk=rom.mod("coredll.dll"),rom.mod("nk.exe")
    version_entry=core.exp()[17][1]
    sys_entry=core.exp()[542][1]
    need(core.exp()[17][0]=="GetVersionEx" and
         core.exp()[717]==("GetVersionExW",version_entry) and
         core.exp()[542]==("GetSystemInfo",sys_entry), "COREDLL export pins")
    dispatch=core.u(sys_entry+6,2,signed=True) % 2**32
    nk_slot=(0xfffffe01-dispatch)//2
    need((dispatch,nk_slot)==(0xfffffde1,16), "GetSystemInfo thunk")
    leaf=nk.u(0x8c1f15dc+4*nk_slot)
    need(leaf==0x8c1f9d2c, "NK table mismatch")
    ver_expected=(276,2,12,0,3)
    sys_expected=(4,0,4096,65536,0x7fffffff,1,1,10005,65536,4,0)
    cases=[]
    for a,fill in ((0x11010000,0x7b),(0x11020000,0xf2)):
        v, was, got=use_vm(VM,sentinel,core,version_entry,276,a,fill,init_size=True)
        values = unpack_from("<5I",v)
        need(values==ver_expected and got["return_r0"]==1 and
             v[20:22]==b"\0\0" and v[22:]==was[22:] and
             got["steps"]==15 and [r["relative_offset"] for r in got["stores"]]==[0,4,8,12,16,20],
             "GetVersionEx projection")
        st, in0, pcut=use_vm(VM,sentinel,core,sys_entry,36,a,fill,branch=dispatch)
        need(st==in0 and not pcut["stores"] and pcut["steps"]==3,
             "GetSystemInfo user dispatch cut")
        sb, _, pron=use_vm(VM,sentinel,nk,leaf,36,a,fill)
        svalues=unpack_from("<2H7I2H",sb)
        need(svalues==sys_expected and pron["steps"]==25 and len(pron["stores"])==11,
             "isolated SYSTEM_INFO producer")
        cases.append(dict(caller_buffer=hx(a),fill=fill,version_producer=got,
                          systeminfo_public_path={**pcut,"output_unchanged":True},
                          systeminfo_isolated_nk_producer=pron))
    counts=Counter((tuple(r["version"]),r["subsystem"]) for r in rom.headers.values())
    need(counts == {((2,12),9):154}, "OEM E32 descriptor/profile mismatch")
    return dict(e32=[dict(subsystem_version=list(v),subsystem=sub,n=n) for (v,sub),n in sorted(counts.items())],
                romhdr_cpu_field=rom.num(HDR+68,2), public_sysinfo_dispatch_slot=nk_slot,
                os_version=dict(size=276,major=2,minor=12,build=0,platform_id=3,csd=""),
                nk_reported_type=dict(architecture=4,processor_type=10005,reported_page=4096,
                                      allocation_granularity=65536),
                cases=cases, live_windows_ce_session=False,
                notes="Separate caller pin and isolated information writers. Never dispatch to, chain, or return a kernel result to the public caller.")

def shell_probe(rom, VM, sentinel, stack):
    core,shell=rom.mod("coredll.dll"),rom.mod("shell.exe")
    entry=shell.link+shell.header["entry"]
    need(entry == 0x13a3c, "ROM shell entry")
    crva,_,_,ccode=core.sections[0]
    cmd=0x11010000
    shell_base=shell.link+shell.sections[0][0]
    allowed=(shell_base,shell_base+len(shell.sections[0][-1])-8)
    out=[]
    for argument,boundary,steps,key,request in (
        ("10",0xfffffddf,49,"U_ropen","con"),
        ("-c",0xfffffdf1,73,"LoadLibraryW","COREDLL.DLL"),
    ):
        v=VM(ccode)
        v.base=core.link+crva
        selector_writes=[]
        def setup(v):
            v.put(stack-0x400,bytes(0x500))
            for module, sections in ((shell,shell.sections),(core,core.sections[1:])):
                for rva,vs,_,data in sections:
                    # Standard zero extension of the section's virtual tail;
                    # no runtime structs, handles, or context are populated.
                    v.put(module.link+rva,data.ljust(vs,b"\0"))
            v.put(cmd,(argument+"\0").encode("utf-16le"))
        def recorder(e):
            if e["kind"]=="WRITE":
                selector_writes.append(dict(va=hx(e["addr"]),pc=e["pc"].lower(),value=e["value"]))
        try:
            v.run(b"",entry=entry,
                  abi={"r4":0,"r5":0,"r6":cmd,"r7":0,"PR":sentinel},
                  setup=setup,allowed=allowed,
                  allowed_extra=((v.base,v.base+len(ccode)-8),),
                  budget=160,stop_at=sentinel, output_size=0,
                  watch=((0x160dc,0x160e0,"startup_option"),),observer=recorder)
        except ValueError as exc:
            need(str(exc)==f"external control transfer {boundary:08x}" and
                 v.steps==steps, f"{key}: wrong stop ({exc}, {v.steps})")
        else:
            raise ValueError(f"{key}: dispatch unexpectedly returned")
        regs=v.regs()
        text=read_z(v.read,regs["r4"],"utf-16le")
        need(text==request and (argument=="-c") == bool(selector_writes), "startup branch")
        need((key!="U_ropen" or regs["r5"]==0x10000) and v.mem[0x160c4]==0,
             "transport state or original open mode")
        out.append(dict(caller_lpwstr=argument,steps=steps,callee_name=key,
                        request_name=text,requested_mode=(hx(regs["r5"]) if key=="U_ropen" else None),
                        dispatch_boundary=hx(boundary),last_guest_pc=hx(v.pc),
                        caller_program_return=hx(regs["PR"]),
                        selector_writes=selector_writes,returned_transport_handle=False))
    return dict(entry=hx(entry),runs=out,
                direct_abi_caller_not_oem_launch=True,command_loop_reached=False,
                live_transport_confirmed=False,handle_synthesized=False)

def main():
    ap=ArgumentParser(description=__doc__)
    ap.add_argument("addressed_image",type=Path)
    ap.add_argument("recovery_py",type=Path)
    ap.add_argument("registry_py",type=Path)
    ap.add_argument("vm_py",type=Path)
    args=ap.parse_args()
    for path,expect in ((args.recovery_py,DECODER),(args.registry_py,REGISTRY),(args.vm_py,INTERPRETER)):
        need(h(path.read_bytes())==expect, f"wrong helper pin ({path.name})")
    need(version("pypcode")=="3.3.3","wrong pypcode release")
    rom=ROM(args.addressed_image.read_bytes(),runpy.run_path(str(args.recovery_py))["ce_blocks"])
    parse_init=runpy.run_path(str(args.registry_py))["run"]
    vm=runpy.run_path(str(args.vm_py))
    emit=dict(scope="isolated stock ABI/observer evidence and static OEM launch plan, not live CE",
              addressed_image_sha256=IMAGE,pypcode=version("pypcode"),
              initial_registry=boot_graph(rom,parse_init),
              native_abi=native_abi(rom,vm["VM"],vm["SENTINEL"]),
              native_shell=shell_probe(rom,vm["VM"],vm["SENTINEL"],vm["STACK"]),
              binding=link_evidence(rom),closed_gates=[],status="NO_GO")
    print(json.dumps(emit,sort_keys=True,indent=2))

if __name__=="__main__":
    main()
