#!/usr/bin/env python3
"""Independent QEMU SH-4 CPU-only recheck: two ROM paths, no CE boot."""
import argparse
import json
from pathlib import Path
import re
import resource
import runpy
import struct
import subprocess
import tempfile
import time

from rom_nooptics import PINS, check, h, hx

FIXTURE = Path(__file__).with_suffix(".S")
QMP_SHA = "7e0dd5f65e8572e1a9ff1f3c50f39ae4386e27c4afe449a39f16103b35ce4191"
BASE = 0x8C040000
RECEIPT = 0x8C04E000
RAW_OFFSET = 0x80
CODEC_OFFSET = 0x100
RAM_MASK = 0x1FFFFFFF
ROMHDR = 0x8D2F66CC
CODE = (
    (0x8C20AA68,0x8C20AB08), (0x8C2157E8,0x8C2159B0),
    (0x8C20EB10,0x8C20EB60), (0x8C20EFA8,0x8C20F0FC), (0x8C20F2E0,0x8C20F418),
)
MARK = 0xA5


def merge(ranges):
    out=[]
    for a,b in sorted(ranges):
        if out and a<=out[-1][1]:
            out[-1]=(out[-1][0],max(b,out[-1][1]))
        else:
            out.append((a,b))
    return out


def build(args,tmp,source):
    obj,elf,raw=(tmp/x for x in ("calls.o","calls.elf","calls.bin"))
    pre=args.binutils_prefix
    for cmd in (
        [pre+"as","-little","--isa=sh4","--defsym",f"SRC={source['rom_position']}",
         "--defsym",f"STORED={source['csize']}",str(FIXTURE),"-o",str(obj)],
        [pre+"ld","-EL",f"-Ttext={hex(BASE)}","--entry=_start",str(obj),"-o",str(elf)],
        [pre+"objcopy","-O","binary","-j",".text",str(elf),str(raw)],
    ):
        subprocess.run(cmd,check=True)
    return raw


def fixture(args, sparse, model, previous, proof, QMP, tmp):
    rows=previous["file_table"](model)
    codec,raw=rows[0],rows[4]
    check((codec["name"],codec["size"],codec["csize"])==("wince.nls",136398,77905)
        and (raw["name"],raw["size"],raw["csize"])==("LK841_17.fnt",6663,6663),"ROM controls changed")
    selected_start=ROMHDR+84+model.nmods*32
    ranges=list(CODE)
    ranges.extend(((0x8C1F222C,0x8C1F2230),(ROMHDR,ROMHDR+84),
                   (selected_start,selected_start+5*28)))
    for index in range(5):
        name_p=sparse.u(selected_start+28*index+20)
        ranges.append((name_p,name_p+len(rows[index]["name"])+1))
    for row in (raw,codec):
        data=row["rom_position"]
        ranges.append((data,data+row["csize"]))
    r=merge(ranges)
    code=build(args,tmp,codec)
    expected_mark=bytes([MARK])*(CODEC_OFFSET+1230+16)
    result_area=tmp/"client-buffers.bin"
    result_area.write_bytes(expected_mark)
    localmem=tmp/"readback.bin"
    log=tmp/"stderr"
    trace=tmp/"exec"
    cmd=[args.qemu,"-M","r2d","-nodefaults","-nic","none","-display","none",
         "-serial","none","-monitor","none","-qmp","stdio","-S","-d","in_asm","-D",str(trace)]
    if args.qemu_data:
        cmd.extend(("-L",str(args.qemu_data)))
    image_receipt=[]
    for i,(a,b) in enumerate(r):
        contents=sparse.read(a,b-a)
        name=tmp/f"section{i}.bin"
        name.write_bytes(contents)
        cmd.extend(("-device",f"loader,file={name},addr={a & RAM_MASK:#x},force-raw=on"))
        image_receipt.append(dict(logical_address=hx(a),physical_address=hx(a & RAM_MASK),
                                  size=b-a,sha256=h(contents)))
    for fn,va in ((code,BASE),(result_area,RECEIPT)):
        cmd.extend(("-device",f"loader,file={fn},addr={va & RAM_MASK:#x},force-raw=on"))
    cmd.extend(("-device",f"loader,addr={BASE:#x},cpu-num=0"))
    version=subprocess.check_output([args.qemu,"--version"],text=True).splitlines()[0]
    check("version 10.0.13" in version,"QEMU release differs")
    with log.open("wb") as err:
        proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,
                              preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_CORE,(0,0)))
    try:
        q=QMP(proc)
        check(int(q.pc(),16)==BASE,"did not start at own caller")
        check(not any(x.get("inserted") for x in q.do("query-block")),"unexpected optical/other block device")
        q.do("cont")
        end=time.monotonic()+6
        while time.monotonic()<end:
            observed=q.dump((RECEIPT+16)&RAM_MASK,4,localmem)
            if observed==struct.pack("<I",1):
                break
            time.sleep(0.02)
        else:
            raise TimeoutError(f"no caller completion, {q.pc()}")
        q.do("stop")
        result=q.dump(RECEIPT & RAM_MASK,len(expected_mark),localmem)
        q.do("quit")
        check(proc.wait(timeout=4)==0,"QEMU termination")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdin.close()
        proc.stdout.close()
    check(not log.read_text(), "unexpected QEMU stderr")
    addrs={int(m,16) for m in re.findall(r"^0x([0-9a-fA-F]+):",trace.read_text(),re.M)}
    code_ranges=(*CODE,(BASE,BASE+code.stat().st_size))
    check({BASE,0x8C20AA68,0x8C2157E8,0x8C20F2FC,0x8C20EFA8}.issubset(addrs) and
          all(any(lo<=a<hi for lo,hi in code_ranges) for a in addrs),"execution escaped call fixture")
    p,flen,p_copy,count,done=struct.unpack_from("<5I",result)
    check((p,flen,p_copy,count,done)==(raw["rom_position"],6663,RECEIPT+RAW_OFFSET+8,1230,1),
          "guest return registers differ")
    intended=[
        (RAW_OFFSET,model.read(p,64),proof["distinct_stock_ROM_mapping_copy_cases"][0]["copy"][0]["outcome_sha256"]),
        (CODEC_OFFSET,model.expand(model.read(codec["rom_position"],codec["csize"]))[0][135168:],
         proof["separate_stock_ROM_codec_cases"][3]["output_sha256"]),
    ]
    results=[]
    for start,expected,sha in intended:
        stop=start+8+len(expected)
        copied=result[start+8:stop]
        check(copied==expected and sha==h(copied),"independent three-way byte comparison")
        check(result[start:start+8]==expected_mark[start:start+8] and
              result[stop:stop+8]==expected_mark[stop:stop+8],"changed guards")
        results.append(dict(byte_count=len(copied),sha256=h(copied),
                            matches_independent_host_and_pypcode=True,guards_intact=True))
    return dict(qemu_version=version,qemu_binary_sha256=h(Path(args.qemu).read_bytes()),
                fixture_sha256=h(code.read_bytes()),qmp_helper_sha256=QMP_SHA,
                fixture_entry=hx(BASE),only_expected_code_translated=True,
                no_block_device_attached=True,rom_image_windows=image_receipt,
                returned_rom_pointer=hx(p),rom_file_size=flen,results=results,
                authentic_ce_boot=False,w32a_registration=False,file_handle=False,
                note="Own caller plus two unchanged ROM leaves in an independent CPU engine, not a cold start.")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("image","coverage","decoder","gen2_rom_parser","gen2_sparse_reader","gen3_predecessor",
                "pypcode_receipt","qmp_helper"):
        p.add_argument(key,type=Path)
    p.add_argument("--qemu",required=True)
    p.add_argument("--qemu-data",type=Path)
    p.add_argument("--binutils-prefix",default="sh4-linux-gnu-")
    a=p.parse_args()
    for key in ("image","coverage","decoder","gen2_rom_parser","gen2_sparse_reader","gen3_predecessor"):
        check(h(getattr(a,key).read_bytes())==PINS[key],f"wrong pinned {key}")
    check(h(a.qmp_helper.read_bytes())==QMP_SHA,"wrong QMP helper")
    QMP=runpy.run_path(str(a.qmp_helper))["QMP"]
    previous=runpy.run_path(str(a.gen3_predecessor))
    body=a.image.read_bytes()
    sparse=runpy.run_path(str(a.gen2_sparse_reader))["Sparse"](body,json.loads(a.coverage.read_text()))
    model=runpy.run_path(str(a.gen2_rom_parser))["ROM"](body,runpy.run_path(str(a.decoder))["ce_blocks"])
    proof=json.loads(a.pypcode_receipt.read_text())
    check(proof["pins"]==PINS and proof["native_calls"]==38,"wrong first experiment")
    with tempfile.TemporaryDirectory(prefix="g3-rom-qemu-") as directory:
        out=fixture(a,sparse,model,previous,proof,QMP,Path(directory))
    print(json.dumps(out,indent=2,sort_keys=True))


if __name__=="__main__":
    main()
