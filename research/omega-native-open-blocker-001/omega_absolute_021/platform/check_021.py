#!/usr/bin/env python3
"""Exercise authored PCMCIA attribute metadata, and optionally the O20 bounded NK entry.
Keep board responses untouched. No network listeners or physical access."""
import argparse, importlib.util, json, os, struct, subprocess, sys, tempfile, time
from hashlib import file_digest, sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
R = Path("research/omega-native-open-blocker-001")
def sha(p):
    with p.open("rb") as f: return file_digest(f, "sha256").hexdigest()
def eq(x, y, why):
    if x != y: raise ValueError(f"{why}: {x!r} != {y!r}")
def mod(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m
def head(p): return subprocess.check_output(["git","-C",str(p),"rev-parse","HEAD"],text=True).strip()

def fixture(w, direct, h):
    for suffix, args in [
        ("as",["--isa=sh4","-little","--defsym",f"DIRECT={int(direct)}",str(HERE/"assistance.S"),"-o","a.o"]),
        ("ld",["-EL","-Ttext=0xa0000000","--entry=_start","a.o","-o","a.elf"]),
        ("objcopy",["-O","binary","-j",".text","a.elf","a.bin"]),
    ]:
        subprocess.run([w/"sysroot/usr/bin"/("sh4-linux-gnu-"+suffix),*args],check=True,cwd=h,timeout=10)
    raw=(h/"a.bin").read_bytes()
    flash=h/"guest.flash"
    with flash.open("wb") as f:
        f.write(raw); f.truncate(16<<20)
    return flash, sha256(raw).hexdigest()

def single(qemu, data, flash, mon, d, direct, corrected):
    dest = d/"result.bin"
    cmd=[str(qemu),"-L",str(data),"-M","r2d","-cpu","sh7751r","-S",
         "-qmp","stdio","-nodefaults","-display","none","-serial","none","-monitor","none",
         "-nic","none","-no-reboot","-drive",f"if=pflash,index=0,format=raw,readonly=on,file={flash}"]
    with mon.machine(cmd,d,os.environ.copy()) as q:
        pc=q.pc(); q.call("cont")
        for _ in range(100):
            q.call("pmemsave",val=0x0c008000,size=200,filename=str(dest))
            words = struct.unpack("<50I",dest.read_bytes())
            if words[-1] == 0x21444e45: break
            time.sleep(.01)
        else: raise RuntimeError("authored normal guest did not complete")
        q.call("stop")
    eq(words[0],0x21214d4d,"guest marker")
    obs=list(zip(words[1:-1:3],words[2:-1:3],words[3:-1:3]))
    for v,(current,u,i) in enumerate(obs):
        want=v if corrected else ((v&7)|((v>>3)<<1))
        eq([u,i],[want,want],"readback of independently written UTLB/ITLB")
        eq(current,15-v if direct else 0xffffffff,"PTEA later software value")
    return {"reset_pc":hex(pc),"assigned_nibbles":list(range(16)),
            "later_PTEA_read": [a for a,b,c in obs] if direct else None,
            "loaded_UTLB_attr":[b for a,b,c in obs],"direct_ITLB_attr":[c for a,b,c in obs],
            "captured_UTLB_hits":sum(v==b for v,(_,b,c) in enumerate(obs)),
            "direct_ITLB_hits":sum(v==c for v,(_,b,c) in enumerate(obs)),
            "PTEL_V":0,"MMUCR_AT":0}

def memory_control(base20, w, qemu, data, mon, tmp, case):
    # The immutable GENESIS body uses PC=P2 at reset; our 11.1.4 stopped first
    # at PC=0. Add an authored jump to its linked entry inside the lab flash.
    # This selects no OEM state or response. Only normal successful RAM accesses.
    gen=mod(base20/R/"genesis_003/emu_sh4.py","genesis_mmu")
    original=Path(gen.__file__).with_name("emu_mmu.S")
    body=original.read_text(); eq(body.count("_start:"),1,"GENESIS entry")
    pre="_start:\n        mov.l 1f,r0\n        jmp @r0\n         nop\n        .balign 4\n1:      .long 2f\n2:"
    (tmp/"emu_mmu.S").write_text(body.replace("_start:",pre))
    gen.__file__=str(tmp/"emu_sh4.py")
    flash, blob, syms = gen.build(str(w/"sysroot/usr/bin/sh4-linux-gnu-"),"mmu",case,tmp)
    cmd=[str(qemu),"-L",str(data),"-M","r2d","-cpu","sh7751r","-S","-qmp","stdio",
         "-nodefaults","-nic","none","-serial","none","-monitor","none","-display","none",
         "-drive",f"if=pflash,index=0,format=raw,readonly=on,file={flash}"]
    with mon.machine(cmd,tmp,os.environ.copy()) as q:
        q.call("cont"); buf=tmp/"ram"; fmt=struct.Struct("<"+"I"*len(gen.MMU_FIELDS))
        for _ in range(100):
            q.call("pmemsave",val=gen.PHYS_RECEIPT,size=fmt.size,filename=str(buf))
            obs=dict(zip(gen.MMU_FIELDS,fmt.unpack(buf.read_bytes()),strict=True))
            if obs["outcome"]: break
            time.sleep(.01)
        q.call("stop")
    eq(obs["magic"],0x47334d4d,"GENESIS positive fixture")
    eq(obs["outcome"],1,"normal completion")
    checks=gen.mmu_checks(case,obs,syms); eq(all(checks.values()),True,"GENESIS checks")
    return {"fixture":blob,"GENESIS_asm_sha256":sha(original),"authored_P2_entry":True,
            "normal_completion":True,"checks":checks,
            "actual_read_sequence":[obs["value_"+k] for k in (("a1","a2","b1","b2","a3") if case==1 else ("a1",))]}

def nk_case(base20, decoded, qemu, data, name, d):
    # Only a patched emulator may pass the O20 stopping point.
    legacy=mod(base20/R/"omega_absolute_020/ce/nk_tmu_ab_020.py","legacy020")
    corefile=base20/legacy.HIST/"qemu_core_010.py"
    eq(sha(corefile),legacy.HELPERS[corefile.name],"O10 harness")
    sys.path.insert(0,str(corefile.parent))
    try: core=mod(corefile,"core010")
    finally: sys.path.pop(0)
    image=decoded/"addressed_image.bin"
    eq(sha(base20/"NK.BIN"),legacy.ROM_INPUT,"unmodified OEM input")
    eq(sha(image),"ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906","addressed bytes")
    eq(sha(decoded/"address_map.json"),"e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738","decoded address map")
    log=d/"trace"; err=d/"stderr"
    cmd=legacy.launch_base(qemu,data,log)+["-gdb","stdio","-device",f"loader,file={image},addr=0xc1f0000,force-raw=on","-d","unimp,guest_errors"]
    with legacy.qemu_process(cmd,err) as p:
        dbg=core.Debug(p); dbg.req("qSupported:hwbreak+"); eq(dbg.req("?").startswith("T05"),True,"stop")
        reset=hex(dbg.regs()["pc"])
        prefix=core.prepare(dbg,None,omit="none_enter_only")
        obs={"harness_initial_pc":reset,"selected_entries":dbg.entries,
             "ROMHDR_SHA256":prefix["actual_romhdr_data_sha256"],
             "old_boundary":prefix["natural_platform_boundary"],"OEM_board_read_executed":False}
        if name in ("qemu-ptea","qemu-ptea-arrays"):
            r=dbg.to(0x8c1f3ee2); value=r["r2"]
            r=dbg.to(0x8c1f3ee4)
            eq(dbg.u(r["r4"]),value,"saved prior PTEA (undefined hardware reset value)")
            r=dbg.to(0x8c1f3eea); eq(dbg.u(0xff000034),13,"ordinary software PTEA write")
            board=dbg.to(0x8c1f4960); eq(board["r2"],0xb2000000,"first OEM board target")
            obs.update({"saved_model_value":value,"physical_reset_value_asserted":False,
                        "software_ptea_at_3eea":13,"last_stop_pc":hex(board["pc"]),
                        "next_board_address":hex(board["r2"])})
        else: obs["last_stop_pc"]=prefix["natural_platform_boundary"]["pc"]
    extra=[s for s in (err.read_text()+log.read_text()).splitlines() if s.strip() and
           "terminating on signal" not in s and not legacy.EVENT_RE.search(s)]
    eq(extra,[],"unexpected diagnostics"); obs["TMU_events"]=legacy.events(log)
    return obs

def main():
    a=argparse.ArgumentParser(description=__doc__)
    for s in ("work","base19","base20"): a.add_argument("--"+s,type=lambda p:Path(p).resolve(),required=True)
    a.add_argument("--decoded",type=lambda p:Path(p).resolve())
    args=a.parse_args(); w=args.work; data=w/"qemu-11.1.4/pc-bios"
    eq(head(args.base20),"4789125977a83f0e11e2693dffc0403a06fe910f","baseline 020")
    eq(head(args.base19),"26a78bd6ee778a40bc06dcc0321feec9a4462370","baseline 019")
    irq=mod(args.base20/R/"omega_absolute_020/platform/irq_ab_020.py","irq020")
    mon=irq.load_helpers(args.base19)
    names=["qemu-patched","qemu-ptea","qemu-ptea-arrays"]
    pins={line.split()[1]:line.split()[0] for line in (w/"build-pins.sha256").read_text().splitlines()}
    for n in ["qemu-stock",*names]: eq(sha(w/n),pins[n],n)
    eq(len(set(pins.values())),4,"four distinct binary builds")
    report={"base":head(args.base20),"artifact_sha256":pins,"authored_guest_source_sha256":sha(HERE/"assistance.S"),
            "scope":"LAB SH7751R PCMCIA attribute metadata, with optional detached kernel prefix; not OEM boot",
            "acceptance":"BLOCKER 001 / NO_GO","guest":{},"prefix":{}}
    with tempfile.TemporaryDirectory(prefix="omega021-") as tmp:
        tmp=Path(tmp)
        for direct in (False,True):
            src=tmp/("fixture"+str(direct)); src.mkdir(); flash,h=fixture(w,direct,src)
            for n in names:
                if direct and n=="qemu-patched": continue
                d=tmp/(n+str(direct)); d.mkdir()
                record=single(w/n,data,flash,mon,d,direct,n=="qemu-ptea-arrays")
                report["guest"][d.name]={"authored_raw_sha256":h,**record}
        report["normal_ram_regression"]={}
        for n in (names[0],names[-1]):
            for case in (1,4):
                d=tmp/(n+"-mmu"+str(case)); d.mkdir()
                report["normal_ram_regression"][d.name]=memory_control(
                    args.base20,w,w/n,data,mon,d,case)
        if args.decoded:
            for n in names:
                d=tmp/n; d.mkdir()
                report["prefix"][n]=nk_case(args.base20,args.decoded,w/n,data,n,d)
    print(json.dumps(report,indent=2,sort_keys=True))
if __name__=="__main__": main()
