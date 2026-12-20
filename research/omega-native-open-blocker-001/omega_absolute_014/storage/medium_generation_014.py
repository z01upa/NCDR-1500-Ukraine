#!/usr/bin/env python3
"""Run ordinary R2D+ optical media epochs, using a freestanding author guest."""
# SPDX-License-Identifier: MIT
from __future__ import annotations

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import zlib

BASE = "288cf80cd6c202a3af82839ab9ba3f97dd750842"
TREE = Path("research/omega-native-open-blocker-001")
HERE = Path(__file__).resolve().parent
MEDIA = (281_085_952, "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd")
QEMUS = {
    "10.0.13": "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd",
    "11.1.4": "2b803ed06db66d7525a935561c2e894a1d99e4c014b563b71e0cf5bedd41487a",
}
BIN = {
    "sh4-linux-gnu-as": "f04bd9ca808704c0a4a53294430ae80457276d57502aa8c55d010971b406543e",
    "sh4-linux-gnu-ld": "85db582f731e236d6668ed6e03c7830e05612e6ab30208b907b686ec2a8c6ac1",
    "sh4-linux-gnu-objcopy": "193a64550eaf1488ef19a02c9c1c4899f6c699b4caa7d84ed540c72d82f67f08",
}
CC = {
    "usr/bin/sh4-linux-gnu-gcc-14": "3e84fa1bd4dc35ffab8f584ea5d5146757fee4261e14bbfff7136fb7875edcf7",
    "usr/libexec/gcc-cross/sh4-linux-gnu/14/cc1": "b842940b5207f2dcdbb18b821dfcf0279e5673fda99fc48ab6face6d7045aa25",
}
QMP = Path("genesis_002/emulation.py")
OLD = Path("omega_absolute_013/storage")
DEPS = (
    QMP,
    OLD / "guest_optical_013.c", OLD / "guest_optical_013_start.S", OLD / "guest_optical_013.ld",
    OLD / "OPTICAL-GUEST-013.json",
)
NAMES = ("ZONE.CFG", "BNLZ.MP0", "BNLZ.PDX", "BNLZ.FEA")
S = 2048
PREFIX, MP0_OFFSET, MP0_LENGTH, FEA_BODY = 128, 4085, 61, 1024
FEA_LEVEL, FEA_ORDINAL = 1, 53586
OLD_RESULT, RESULT, OBS, POOL = 0x0C008000, 0x0C020000, 0x0C022000, 0x0C024000
SNAP_SIZE, OBS_SIZE = 16384, 128
MAGIC, DONE = 0x3431474F, 0x21444E45
FIELDS = """magic phase failed done reset_signature not_ready absent_read_sense vendor_page_sense
open_empty read_empty seek_empty stale_read stale_seek closed_read guards_ok no_cursor_read_negative""".split()
STATUS = "BLOCKER 001 / NO_GO"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def hx(value):
    return sha256(value).hexdigest()


def sha_file(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def exact_original(path):
    need(path.is_file() and path.stat().st_size == MEDIA[0] and sha_file(path) == MEDIA[1],
         "not the exact authorized original BeNeLux CD_7184")
    return path


def check_base(repo):
    def git(*argv):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", repo, *argv])
    need(git("rev-parse", "HEAD").decode().strip() == BASE, "exact immutable OMEGA 013 checkout required")
    for p in DEPS:
        local = repo / TREE / p
        need(local.is_file() and not local.is_symlink()
             and local.read_bytes() == git("show", f"{BASE}:{TREE}/{p}"),
             f"immutable dependency differs: {p}")
    return repo / TREE


def standalone_env(root, *fallback):
    out = os.environ.copy()
    out["LD_LIBRARY_PATH"] = ":".join(str(base/a) for base in (root,*fallback) for a in
        ("usr/lib/x86_64-linux-gnu", "lib/x86_64-linux-gnu"))
    return out


def author_flash(stage, root, gcc, work):
    for path, expected in BIN.items():
        need(sha_file(root / "usr/bin" / path) == expected, f"tool hash differs: {path}")
    for path, expected in CC.items():
        need(sha_file(gcc / path) == expected, f"tool hash differs: {path}")
    env = standalone_env(root)
    base, t = stage / OLD, root / "usr/bin"
    body_s, body_o, start_o, elf, binary = (
        work / name for name in ("body.s", "body.o", "start.o", "guest.elf", "guest.bin"))
    cc_options = """-ml -m4-nofpu -Os -ffunction-sections -fdata-sections -ffreestanding
                    -fno-builtin -fno-stack-protector -fno-pic -fno-pie -fno-ident
                    -fno-asynchronous-unwind-tables -fno-unwind-tables
                    -Wall -Wextra -Werror -S""".split()
    for cmd in (
        [gcc / "usr/bin/sh4-linux-gnu-gcc-14", *cc_options, "-I", base,
         HERE / "medium_generation_014.c", "-o", body_s],
        [t / "sh4-linux-gnu-as", "-little", "--isa=sh4", body_s, "-o", body_o],
        [t / "sh4-linux-gnu-as", "-little", "--isa=sh4", base / "guest_optical_013_start.S",
         "-o", start_o],
        [t / "sh4-linux-gnu-ld", "--gc-sections", "-EL", "-T", base / "guest_optical_013.ld",
         start_o, body_o, "-o", elf],
        [t / "sh4-linux-gnu-objcopy", "-O", "binary", "-j", ".text", elf, binary],
    ):
        subprocess.run(cmd, env=env, check=True)
    code = binary.read_bytes()
    need(1000 < len(code) < 16_384, "unexpected private test-program extent")
    flash = work / "author-optical-lifetime.pflash"
    flash.write_bytes(code.ljust(16*1024*1024, b"\xff"))
    return flash, {"bytes":len(code), "sha256":hx(code)}


def metadata(raw):
    return dict(zip(FIELDS, struct.unpack(f"<{len(FIELDS)}I", raw), strict=True))


def decode(raw):
    start = len(FIELDS)*4
    h = metadata(raw[:start])
    words = struct.unpack("<68I",raw[start:])
    optical = [list(words[i:i+4]) for i in range(0,12,4)]
    snapshots = []
    for i in range(12,68,28):
        row = words[i:i+28]
        snapshots.append(dict(generation=row[0], volume=row[1],
            sectors_start=row[2], sectors_after=row[3],
            db=[list(row[4:6]),list(row[6:8])],
            named=[list(row[j:j+4]) for j in range(8,24,4)], fea=list(row[24:28])))
    return h,optical,snapshots


def exact_read(f, off, n):
    need(0<=off<=MEDIA[0] and 0<=n<=MEDIA[0]-off, "host input extent")
    f.seek(off)
    raw=f.read(n)
    need(len(raw)==n,"unexpected host short read")
    return raw


def record(raw):
    lba, big_lba, length, big_length = struct.unpack_from("<I",raw,2)[0],         struct.unpack_from(">I",raw,6)[0],struct.unpack_from("<I",raw,10)[0],         struct.unpack_from(">I",raw,14)[0]
    need(len(raw)>=34 and raw[0]==len(raw) and
         lba==big_lba and length==big_length and (not raw[1])
         and (not raw[26:28].strip(b"\0")) and not raw[25]&0x80
         and 16<=lba<MEDIA[0]//S and length<=MEDIA[0]-lba*S,"host directory extent mismatch")
    return (lba,length,bool(raw[25]&2))


def directory(f, extent, joliet):
    ptr,n,is_folder=extent
    need(is_folder and 0<n<=16*S,"expected bounded host directory")
    raw=exact_read(f,ptr*S,n)
    items={}
    for block in range(0,n,S):
        pos=block
        end=min(n,block+S)
        while pos<end and raw[pos]:
            size=raw[pos]
            need(size>=34 and pos+size<=end,"partial host directory record")
            v=raw[pos:pos+size]
            name_len=v[32]
            need(33+name_len<=size and name_len>0,"invalid host directory identifier")
            key=v[33:33+name_len]
            entry=record(v)
            if key not in (b"\0",b"\1"):
                text=key.decode("utf-16-be" if joliet else "ascii").removesuffix(";1")
                need(text not in items,"duplicate host CD filename")
                items[text]=entry
            pos+=size
        need(not raw[pos:end].strip(b"\0"),"host directory padding")
    return items


def read_part(f, entry, ofs, count):
    start,n,folder=entry
    need(not folder and 0<=ofs<=n and 0<=count<=n-ofs,"host file request outside extent")
    return exact_read(f,start*S+ofs,count)


def host_reference(f):
    dirs=[]; maps=[]
    for lba,typ in ((16,1),(17,2)):
        vol=exact_read(f,lba*S,S)
        need(vol[:7]==bytes((typ,))+b"CD001\x01"
             and (typ==1 or vol[88:91]==b"%/E"),"incorrect independent CD descriptor")
        root=record(vol[156:156+vol[156]])
        db=directory(f,root,typ==2)["DB"]
        dirs.append(list(db[:2]))
        maps.append(directory(f,db,typ==2))
    keys=[maps[0][n] for n in NAMES]
    need(dirs[0]!=dirs[1] and keys==[maps[1][n] for n in NAMES], "host PVD/Joliet differential")
    named=[(k,min(PREFIX,k[1])) for k in keys]
    expected_prefixes=[read_part(f,k,0,n) for k,n in named]
    cross=read_part(f,keys[1],MP0_OFFSET,MP0_LENGTH)
    fea=keys[3]
    header=read_part(f,fea,0,404)
    need(header.startswith(b"(*$SIEMENS&^)") and header[64:66]==b"08", "host FEA family pin")
    catalog,=struct.unpack_from(">I",header,100+FEA_LEVEL*76+72)
    first,logical,rows,last=struct.unpack(">IIHI",read_part(f,fea,catalog+10*FEA_ORDINAL,14))
    need(0<last-first<=8192 and last-first<=logical<=32768,"bounded host FEA member")
    packed=read_part(f,fea,first,last-first)
    inflated=inflate(packed,logical)
    return dict(db=dirs, named=[[*k[:2],*k[:2]] for k in keys],
        prefixes=expected_prefixes, cross=cross, stored=packed, logical=inflated,
        fea_ext=[first,last-first,logical,rows])


def inflate(packed,logical):
    decoder=zlib.decompressobj()
    plain=decoder.decompress(packed,logical+1)
    need(len(plain)==logical and decoder.eof and not decoder.unconsumed_tail
         and not decoder.unused_data,"not a bounded exact FEA zlib member")
    return plain


def compact_independent(ref):
    return dict(
        db_extents=ref["db"],
        files=[dict(resource=n,lba=pair[0],bytes=pair[1],sha256_prefix=hx(b),prefix_bytes=len(b))
               for n,pair,b in zip(NAMES,ref["named"],ref["prefixes"],strict=True)],
        mp0_window=dict(offset=MP0_OFFSET,bytes=MP0_LENGTH,sha256=hx(ref["cross"])),
        fea_cell=dict(level=FEA_LEVEL,ordinal=FEA_ORDINAL,
            offset=ref["fea_ext"][0],stored=ref["fea_ext"][1],logical=ref["fea_ext"][2],
            rows=ref["fea_ext"][3],stored_sha256=hx(ref["stored"]),logical_sha256=hx(ref["logical"])))


def check_payload(ref, snapshot, pool):
    need(snapshot["volume"]==MEDIA[0]//S and snapshot["db"]==ref["db"]
         and snapshot["named"]==ref["named"] and snapshot["fea"]==ref["fea_ext"],
         "guest volume, true file positions, or FEA directory differs")
    prefixes=[pool[i*PREFIX:i*PREFIX+len(p)] for i,p in enumerate(ref["prefixes"])]
    cross=pool[4*PREFIX:4*PREFIX+MP0_LENGTH]
    packed=pool[FEA_BODY:FEA_BODY+len(ref["stored"])]
    logical=inflate(packed,ref["fea_ext"][2])
    need(prefixes==ref["prefixes"] and cross==ref["cross"] and packed==ref["stored"]
         and logical==ref["logical"], "read data differs from independent host bytes")
    return dict(mp0_window=dict(offset=MP0_OFFSET,bytes=len(cross),sha256=hx(cross)),
                fea_stored_sha256=hx(packed),fea_logical_sha256=hx(logical),
                prefix_sha256s=[hx(p) for p in prefixes])


def compare_optical(words, payload):
    out=[]
    for i,(profile,p01,p2a,sense) in enumerate(words):
        obs=payload[OBS_SIZE*i:OBS_SIZE*(i+1)]
        need(profile==(0 if i==1 else 8) and sense==(0x023a00 if i==1 else 0)
             and struct.unpack_from(">H",obs,6)[0]==profile and obs[34]==p01 and obs[66]==p2a,
             "raw device profile/sense and in-guest observations diverge")
        out.append(dict(profile=profile,sense=sense,mode_sense_01_medium_type=p01,
            mode_sense_2a_medium_type=p2a,mode_sense_01_sha256=hx(obs[32:48]),
            mode_sense_2a_sha256=hx(obs[64:94]),configuration_sha256=hx(obs[:20])))
    return out


def check_timeline(h,snapshots,ntrace):
    need((h["magic"],h["phase"],h["failed"],h["done"],h["reset_signature"]) ==
         (MAGIC,100,0,DONE,0xeb14),"authored guest did not complete correctly")
    need([h[k] for k in ("not_ready","absent_read_sense","vendor_page_sense")]==
         [0x023a00,0x023a00,0x052400],"expected actual device status contrast missing")
    need([h[k] for k in ("open_empty","read_empty","seek_empty","stale_read","stale_seek",
                         "closed_read","guards_ok","no_cursor_read_negative")]==
         [2,2,2,3,3,4,1,3], "cursor generation or zero-transfer controls failed")
    one,two=snapshots
    need((one["generation"],two["generation"])==(1,2)
         and one["sectors_start"]==0
         and 0<one["sectors_after"]==two["sectors_start"]<two["sectors_after"]==ntrace<=128,
         "cold/eject/remount trace not continuous, or unexpectedly performed an empty read")


def qemu_experiment(version,root,flash,original,qmp,ref,work,toolchain):
    env = standalone_env(root,toolchain)
    q = root / "usr/bin/qemu-system-sh4"
    need(sha_file(q)==QEMUS[version],"wrong pinned QEMU executable")
    escape=lambda path: str(path).replace(",",",,")
    errlog=work/f"{version}.stderr"
    cmd=[q,"-M","r2d","-nodefaults","-nic","none","-display","none","-monitor","none","-serial","none",
         "-S","-qmp","stdio","-L",root/"usr/share/qemu",
         "-drive","if=pflash,index=0,format=raw,readonly=on,file="+escape(flash),
         "-drive","if=ide,index=0,media=cdrom,format=raw,readonly=on,file="+escape(original)]
    with errlog.open("wb") as err:
        proc=subprocess.Popen(cmd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err)
    try:
        with qmp(proc) as mon:
            def slot():
                return next(r for r in mon.do("query-block") if r["device"]=="ide0-cd0")
            def counts():
                d=next(r["stats"] for r in mon.do("query-blockstats") if r["device"]=="ide0-cd0")
                return {k:d[k] for k in ("rd_bytes","rd_operations","wr_bytes","wr_operations")}
            dump=work/f"{version}.mem"
            def phase(expected):
                deadline=time.monotonic()+15
                while time.monotonic()<deadline:
                    h=metadata(mon.dump(RESULT,64,dump))
                    if h["magic"]==MAGIC and h["phase"]==expected and not h["failed"]:
                        return
                    if h["done"]==DONE and h["failed"]:
                        raise ValueError(f"guest failed before phase {expected}: {h} (PC={mon.pc()})")
                    time.sleep(.02)
                raise TimeoutError(f"phase {expected} not reached: {h} (PC={mon.pc()})")

            first=slot()
            empty_allowed=first.get("removable",False)
            reset_pc=mon.pc()
            expected_pc="0x00000000" if version=="11.1.4" else "0xa0000000"
            with flash.open("rb") as authored:
                need(mon.dump(0,64,dump)==authored.read(64),"wrong physical flash at the reset alias")
            need(reset_pc==expected_pc and empty_allowed and first["inserted"]["ro"] is True
                 and first["inserted"]["image"]["virtual-size"]==MEDIA[0],
                 f"not the pinned read-only medium at bare reset: PC={reset_pc} keys={sorted(first)} removable={empty_allowed} ro={first.get('inserted',{}).get('ro')} size={first.get('inserted',{}).get('image',{}).get('virtual-size')}")
            node=first["qdev"]
            mon.do("cont")
            phase(10)
            before=counts()
            mon.do("blockdev-open-tray",id=node)
            mon.do("blockdev-remove-medium",id=node)
            phase(20)
            empty=slot()
            need(empty.get("tray_open") and "inserted" not in empty,"tray is not actually ejected")
            ejected=counts()
            mon.do("blockdev-change-medium",id=node,filename=str(original),format="raw",
                   **{"read-only-mode":"read-only"})
            phase(100)
            mon.do("stop")
            restored=slot()
            need(not restored.get("tray_open") and restored["inserted"]["ro"] is True
                 and restored["inserted"]["image"]["virtual-size"]==MEDIA[0],
                 "expected exact restored read-only drive backend")
            after=counts()
            h,optical,snaps=decode(mon.dump(RESULT,84*4,dump))
            base=struct.unpack("<32I",mon.dump(OLD_RESULT,128,dump))
            ntrace=base[5]
            check_timeline(h,snaps,ntrace)
            trace=tuple(struct.iter_unpack("<III",mon.dump(OLD_RESULT+106*4,ntrace*12,dump)))
            need(all(16<=lba<MEDIA[0]//S and role in (0,1,2,3,32) and p==1 for lba,role,p in trace)
                 and base[6]==ntrace,"full guest sector provenance or shape differs")
            need(all(raw["wr_bytes"]==raw["wr_operations"]==0 for raw in (before,ejected,after))
                 and before==ejected
                 and before["rd_operations"]==snaps[0]["sectors_after"]
                 and after["rd_operations"]==ntrace
                 and before["rd_bytes"]==snaps[0]["sectors_after"]*S
                 and after["rd_bytes"]==ntrace*S,
                 "unexpected QEMU read-only device or backend accounting")
            raw_obs=compare_optical(optical,mon.dump(OBS,3*OBS_SIZE,dump))
            samples=[]
            for i,snapshot in enumerate(snaps):
                n=FEA_BODY+snapshot["fea"][1]
                proof=check_payload(ref,snapshot,mon.dump(POOL+i*SNAP_SIZE,n,dump))
                samples.append({**snapshot,"catalog_namespace":"Primary" if i==0 else "Joliet",
                                **proof})
            need(samples[0]["mp0_window"]==samples[1]["mp0_window"]
                 and samples[0]["fea_stored_sha256"]==samples[1]["fea_stored_sha256"],
                 "before/after data changed on the exact same original")
            return dict(version=version,qemu_sha256=QEMUS[version],starts_at_reset=reset_pc,flash_alias_verified=True,
                cpu_start_commands=1,actual_eject_and_reinsert=True,backend_read_only=True,
                backend_counters=dict(before=before,empty=ejected,after=after),
                guest_read10_sectors=ntrace,guest_trace_sha256=hx(b"".join(struct.pack("<III",*x) for x in trace)),
                media_states=raw_obs,snapshots=samples,
                cursor_controls=dict(open_empty=h["open_empty"],read_empty=h["read_empty"],
                    seek_empty=h["seek_empty"],stale_after_reinsert_read=h["stale_read"],
                    stale_after_reinsert_seek=h["stale_seek"],closed_cursor_read=h["closed_read"],
                    controls_no_read10=True,untouched_output_guard=True),
                absent_read10_sense=h["absent_read_sense"],vendor_mode00_sense=h["vendor_page_sense"],
                legacy_mode01_distinguishes_state=len({x["mode_sense_01_sha256"] for x in raw_obs})>1,
                legacy_mode2a_distinguishes_state=len({x["mode_sense_2a_sha256"] for x in raw_obs})>1)
    except (ValueError,RuntimeError,TimeoutError) as exc:
        raise RuntimeError(f"{version}: {exc}; QEMU diagnostics: {errlog.read_text()}") from exc
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def experiment(args):
    stage=check_base(args.repo)
    original=exact_original(args.original)
    qmp=runpy.run_path(str(stage/QMP))["QMP"]
    with original.open("rb") as source:
        ref=host_reference(source)
    oracle=compact_independent(ref)
    prior=json.loads((stage/OLD/"OPTICAL-GUEST-013.json").read_text())
    need(oracle["fea_cell"]["stored_sha256"] == "38c314edf53d4d71505a92af970e4dcfb668961ba69d6c2e94fd43157c4acfa0"
         and oracle["fea_cell"]["logical_sha256"] == "bcc3eae4e45eb7e90c533e24b87d886e25d3c0e7ca8abfcfbbc1275f7f495edc"
         and oracle["fea_cell"]["logical_sha256"] in json.dumps(prior),
         "found a different FEA anchor than frozen OMEGA 013")
    choices=[("10.0.13",args.toolchain_root)]
    if args.comparison_root is not None:
        choices.append(("11.1.4",args.comparison_root))
    with TemporaryDirectory(prefix="media-014-") as path:
        work=Path(path)
        flash,guest=author_flash(stage,args.toolchain_root,args.sh4cc_root,work)
        versions=[qemu_experiment(v,r,flash,original,qmp,ref,work,args.toolchain_root) for v,r in choices]
    need(sha_file(original)==MEDIA[1],"original changed")
    return dict(base_commit=BASE,evidence="authored-optical-lifecycle",status=STATUS,
                original=dict(bytes=MEDIA[0],sha256=MEDIA[1],unchanged=True),
                independent=oracle,authored_guest=guest,versions=versions,pre_post_equal=True,
                live_filesys=False,live_w32a=False,live_windows_ce=False,live_cdfs=False,
                live_data_manager=False,live_atlas=False,physical=False,iso_created=False)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("repo","original","toolchain-root","sh4cc-root"):
        p.add_argument("--"+opt,required=True,type=lambda v:Path(v).resolve())
    p.add_argument("--comparison-root",type=lambda v:Path(v).resolve())
    args=p.parse_args(argv)
    try:
        r=experiment(args)
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        print(f"optical_014: {exc}",file=sys.stderr)
        return 2
    print(json.dumps(r,sort_keys=True, indent=2,ensure_ascii=False))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
