#!/usr/bin/env python3
"""Exercise real pending unit attention when a same-medium exchange is unpolled."""
# SPDX-License-Identifier: MIT
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import medium_generation_014 as base

HERE = Path(__file__).resolve().parent
CORE = base.HERE
FIELDS = """magic phase failed done capacity pre_lba post_lba pre_size post_size
media_generation_before media_generation_after first_sense second_sense stale_status
old_could_pass_without_consuming_attention offsets_checked no_read_late guard_unchanged
pre_sectors post_sectors""".split()
MAGIC_A=0x414F3431


def flash_new(stage, root, gcc, work):
    for name,pin in base.BIN.items():
        base.need(base.sha_file(root/"usr/bin"/name)==pin,"wrong licensed GNU binary")
    for name,pin in base.CC.items():
        base.need(base.sha_file(gcc/name)==pin,"wrong licensed compiler pin")
    support=stage/base.OLD
    env=base.standalone_env(root)
    bins=root/"usr/bin"
    asm,obj,start,elf,raw=(work/n for n in ("body.s","body.o","start.o","q.elf","q.bin"))
    for cmd in (
        [gcc/"usr/bin/sh4-linux-gnu-gcc-14","-ml","-m4-nofpu","-Os","-ffunction-sections","-fdata-sections",
         "-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pic","-fno-pie","-fno-ident",
         "-fno-asynchronous-unwind-tables","-fno-unwind-tables","-Wall","-Wextra","-Werror",
         "-I",support,"-I",CORE,"-S",HERE/"optical_attention_014.c","-o",asm],
        [bins/"sh4-linux-gnu-as","-little","--isa=sh4",asm,"-o",obj],
        [bins/"sh4-linux-gnu-as","-little","--isa=sh4",support/"guest_optical_013_start.S","-o",start],
        [bins/"sh4-linux-gnu-ld","--gc-sections","-EL","-T",support/"guest_optical_013.ld",start,obj,"-o",elf],
        [bins/"sh4-linux-gnu-objcopy","-O","binary","-j",".text",elf,raw],
    ):
        subprocess.run(cmd,env=env,check=True)
    code=raw.read_bytes()
    base.need(1000<len(code)<16384,"unexpected authored flash size")
    flash=work/"attn.pflash"
    flash.write_bytes(code.ljust(16*1024*1024,b"\xff"))
    return flash,dict(bytes=len(code),sha256=base.hx(code))


def run_one(version,root,root10,flash,original,cos,oracle,work):
    q=root/"usr/bin/qemu-system-sh4"
    base.need(base.sha_file(q)==base.QEMUS[version], "wrong QEMU pinned version")
    escape=lambda p:str(p).replace(",",",,")
    cmd=[q,"-M","r2d","-nodefaults","-nic","none","-display","none","-monitor","none","-serial","none",
         "-S","-qmp","stdio","-L",root/"usr/share/qemu",
         "-drive","if=pflash,index=0,format=raw,readonly=on,file="+escape(flash),
         "-drive","if=ide,index=0,media=cdrom,format=raw,readonly=on,file="+escape(original)]
    err=work/(version+".err")
    with err.open("wb") as stderr:
        proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,
                              env=base.standalone_env(root,root10))
    try:
        with cos(proc) as mon:
            def slot():
                return next(r for r in mon.do("query-block") if r["device"]=="ide0-cd0")
            def counts():
                c=next(r["stats"] for r in mon.do("query-blockstats") if r["device"]=="ide0-cd0")
                return [c[k] for k in ("rd_bytes","rd_operations","wr_bytes","wr_operations")]
            def until(phase,deadline=15):
                start=time.monotonic()
                while time.monotonic()-start<deadline:
                    raw=mon.dump(base.RESULT,80,dump)
                    h=dict(zip(FIELDS,struct.unpack("<20I",raw),strict=True))
                    if h["phase"]==phase and h["magic"]==MAGIC_A:
                        return h
                    if h["done"]==base.DONE and h["failed"]:
                        raise ValueError(f"guest failure in phase {h['phase']}: {h}")
                    time.sleep(.02)
                raise TimeoutError(f"guest did not reach phase {phase}: {h!r}; PC={mon.pc()}")

            dump=work/(version+".mem")
            node=slot()["qdev"]
            actual=mon.pc()
            expected="0x00000000" if version=="11.1.4" else "0xa0000000"
            with flash.open("rb") as author:
                base.need(actual==expected and mon.dump(0,64,dump)==author.read(64)
                          and slot()["inserted"]["ro"] is True,"unexpected initial board state")
            mon.do("cont")
            until(30)
            mon.do("stop")
            base.need(mon.do("query-status")["running"] is False,"guest not paused before exchange")
            at_start=counts()
            mon.do("blockdev-open-tray",id=node)
            mon.do("blockdev-remove-medium",id=node)
            tray=slot()
            base.need(tray["tray_open"] is True and "inserted" not in tray,"no genuine empty interval")
            mon.do("blockdev-change-medium",id=node,filename=str(original),format="raw",
                   **{"read-only-mode":"read-only"})
            alive=slot()
            base.need(alive.get("tray_open",False) is False and alive["inserted"]["ro"] is True
                      and alive["inserted"]["image"]["virtual-size"]==base.MEDIA[0]
                      and mon.do("query-status")["running"] is False and at_start==counts(),
                      "simultaneous I/O or wrong media in deliberately unpolled interval")
            mon.do("cont")
            h=until(100)
            mon.do("stop")
            after=counts()
            base.need(h["done"]==base.DONE and h["failed"]==0 and h["capacity"]==base.MEDIA[0]//base.S
                and h["first_sense"]==0x023a00 and h["second_sense"]==0x062800
                and h["media_generation_before"]==1 and h["media_generation_after"]==2
                and h["old_could_pass_without_consuming_attention"]==1 and h["stale_status"]==3
                and h["offsets_checked"]==2 and h["no_read_late"]==h["guard_unchanged"]==1,
                "pending attention, cursor rejection or no-transfer invariant missing")
            raw=mon.dump(base.POOL,128+base.MP0_LENGTH,dump)
            before=raw[:base.MP0_LENGTH]; after_bytes=raw[128:]
            lba,n=oracle["named"][1][:2]
            base.need((h["pre_lba"],h["pre_size"])==(h["post_lba"],h["post_size"])==(lba,n)
                    and before==after_bytes==oracle["cross"],
                    "actual old/new file/directory identity differs from independent MP0 reader")
            base.need(at_start==[h["pre_sectors"]*base.S,h["pre_sectors"],0,0]
                     and after==[h["post_sectors"]*base.S,h["post_sectors"],0,0],
                     "expected no backend activity from controls; optical continuity lost")
            return dict(version=version,initial_pc=actual,guest_not_running_between_eject_and_reinsert=True,
                        real_empty_state_on_qmp=True,only_resumed_same_guest=True,
                        boot_n=1,test_unit_ready_failures=[h["first_sense"],h["second_sense"]],
                        observed_backend_counters_order=["read_bytes","read_operations","write_bytes","write_operations"],
                        backend_before_and_during_swap=at_start,backend_after=after,
                        media_generation=[h["media_generation_before"],h["media_generation_after"]],
                        cursor_would_be_current_if_event_ignored=True,
                        old_cursor_rejected_as_stale=True,stale_control_read_no_sectors=True,
                        by_name_mp0_window=dict(offset=base.MP0_OFFSET,bytes=len(before),sha256=base.hx(before)))
    except (ValueError,RuntimeError,TimeoutError) as exc:
        raise RuntimeError(f"{version}: {exc}; emulator diagnostics: {err.read_text()}") from exc
    finally:
        if proc.poll() is None:
            proc.terminate()
        try: proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("repo","original","toolchain-root","sh4cc-root","comparison-root"):
        p.add_argument("--"+opt,required=True,type=lambda x:Path(x).resolve())
    args=p.parse_args()
    try:
        stage=base.check_base(args.repo)
        original=base.exact_original(args.original)
        cos=runpy.run_path(str(stage/base.QMP))["QMP"]
        with original.open("rb") as f:
            ref=base.host_reference(f)
        with TemporaryDirectory(prefix="attn-014-") as temp:
            work=Path(temp)
            flash,new=flash_new(stage,args.toolchain_root,args.sh4cc_root,work)
            runs=[run_one(v,r,args.toolchain_root,flash,original,cos,ref,work)
                  for v,r in (("10.0.13",args.toolchain_root),("11.1.4",args.comparison_root))]
        base.need(base.sha_file(original)==base.MEDIA[1],"CD unexpectedly changed")
    except (OSError,KeyError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print(f"optical_attention_014: {exc}",file=sys.stderr)
        return 2
    print(json.dumps(dict(base_commit=base.BASE,evidence="author-optical-unpolled-exchange",
        status=base.STATUS,original=dict(bytes=base.MEDIA[0],sha256=base.MEDIA[1],unchanged=True),
        guest=new,versions=runs,win_ce=False,w32a=False,cdfs=False,data_manager=False,atlas=False,
        physical=False,iso_created=False),sort_keys=True,indent=2))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
