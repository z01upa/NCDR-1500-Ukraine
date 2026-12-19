"""Execute authored SH-4 SM501 diagnostics in a whole QEMU R2D VM; observe actual pixels.

Only a tiny original test flash is generated, never an ISO or Siemens device image.
QMP does not load guest RAM, program registers, answer any service, or draw.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import time

HELPER_PIN = "7e0dd5f65e8572e1a9ff1f3c50f39ae4386e27c4afe449a39f16103b35ce4191"
BASELINE = "2875b66de35029b05fa3d7714e6a9797087bbc90"
MODEL_PINS = {"deb13_10.0.13": "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd"}
W, H = 16, 12
FRAME_LEN = W * H * 2
DONE = 0x5637464D
MAILBOX_PHYS = 0x0C005000
VRAM_PHYS = 0x10000000
FB0 = 0x1000
FB1 = 0x2000
START_OP = 0x80010000
RECT_ONLY = 0x00010000
FIELDS = ("device_id", "crt_ctrl", "display_addr", "op_ctrl_readback", "done")
CASES = (
    ("present_raster", FB0, 16, START_OP, None),
    ("without_start_bit", FB0, 16, RECT_ONLY, None),
    ("selection_is_other_buffer", FB1, 16, START_OP, None),
    ("zero_pitch_rejected", FB0, 0, START_OP, None),
    ("fallback_raster", FB0, 16, START_OP, 0),
)


def require(q, s):
    if not q:
        raise ValueError(s)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read_sha(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def ppm_read(raw):
    # QMP writes a short P6 header followed by packed RGB24. Consume exactly
    # the header delimiter so a low color component byte is never stripped.
    require(len(raw) >= 12 and raw.startswith(b"P6\n"), "not P6")
    size, at = raw[3:].split(b"\n", 1)
    w, h = (int(n) for n in size.split())
    require(0 < w <= 4096 and 0 < h <= 4096, "invalid P6 size")
    require(at.startswith(b"255\n"), "not RGB24")
    pix = at[4:]
    require(len(pix) == 3 * w * h, "wrong P6 payload size")
    return w, h, pix


def oracle(fb, pitch, op):
    a = [0x001f] * (W * H)
    a[0] = 0xffff
    b = [0xffe0] * (W * H)
    if pitch == W and op & 0x80000000:
        for y in range(3, 7):
            for x in range(2, 7):
                a[y * W + x] = 0x07e0
    vram0 = struct.pack(f"<{W*H}H", *a)
    vram1 = struct.pack(f"<{W*H}H", *b)
    rgb = bytes(c for v in (a if fb == FB0 else b)
                for c in (((v // 2048) % 32) * 8, ((v // 32) % 64) * 4, (v % 32) * 8))
    return vram0, vram1, rgb


def build(stem, tmp, source, fb, pitch, op):
    o, elf, b, flash = [tmp / n for n in ("program.o", "program.elf", "program.bin", "scratch.flash")]
    subprocess.run([stem+"as", "-little", "--isa=sh4", "--defsym", f"SELECT_FB={fb}",
                    "--defsym", f"ROW_PITCH={pitch}", "--defsym", f"START_WORD={op}",
                    str(source), "-o", str(o)],check=True,timeout=25)
    subprocess.run([stem+"ld", "-EL","-Ttext=0xa0000000","--entry=_start",
                    str(o),"-o",str(elf)],check=True,timeout=25)
    subprocess.run([stem+"objcopy","-O","binary","-j",".text",str(elf),str(b)],check=True,timeout=25)
    firmware = b.read_bytes()
    require(128 < len(firmware) < 1024,"unexpected probe size")
    flash.write_bytes(firmware.ljust(16*1024*1024,b"\xff"))
    return flash, firmware


def run_case(a, qmp_type, tmp, case):
    label, fb, pitch, op, pixman = case
    sub = tmp / label
    sub.mkdir()
    flash, code = build(a.binutils_prefix,sub,Path(__file__).with_suffix(".S"),fb,pitch,op)
    ram, logs, ppm = [sub/n for n in ("readback", "qemu.stderr", "picture.ppm")]
    cmd = [a.qemu,"-M","r2d","-S","-nodefaults","-nic","none","-display","none",
           "-serial","none","-monitor","none","-qmp","stdio","-drive",
           f"if=pflash,index=0,format=raw,readonly=on,file={flash}"]
    if a.qemu_data:
        cmd += ["-L",a.qemu_data]
    if pixman is not None:
        cmd += ["-global",f"sysbus-sm501.x-pixman={pixman}"]
    with logs.open("wb") as err:
        p = subprocess.Popen(cmd,stdout=subprocess.PIPE,stdin=subprocess.PIPE,stderr=err)
    try:
        with qmp_type(p) as q:
            pc = q.pc()
            require(pc == "0xa0000000","not cold R2D PC")
            prior = q.dump(MAILBOX_PHYS, 20, ram)
            require(prior == bytes(20),"authored completion already present")
            q.do("cont")
            for _ in range(240):
                after = dict(zip(FIELDS,struct.unpack("<5I",q.dump(MAILBOX_PHYS,20,ram)),strict=True))
                if after["done"] == DONE:
                    break
                time.sleep(.015)
            require(after["done"]==DONE,"guest never reached own observation end")
            q.do("stop")
            require(after["device_id"]==0x050100A0 and after["crt_ctrl"]==0x305 and
                    after["display_addr"]==fb and after["op_ctrl_readback"]==RECT_ONLY,
                    f"wrong actual device readback: {after!r}")
            raw0 = q.dump(VRAM_PHYS+FB0,FRAME_LEN,ram)
            raw1 = q.dump(VRAM_PHYS+FB1,FRAME_LEN,ram)
            q.do("screendump",filename=str(ppm),format="ppm")
            w,h,data = ppm_read(ppm.read_bytes())
            e0,e1,pixels = oracle(fb,pitch,op)
            require((w,h)==(W,H),"unconfigured display")
            require((raw0,raw1)==(e0,e1),"off-screen/visible VRAM not the authored geometry")
            require(data==pixels,"QMP pixels do not equal independent RGB16 oracle")
            mid = tuple(data[3*(4*W+5):3*(4*W+5)+3])
            corner = tuple(data[:3])
            return dict(reset_pc=pc, program_sha256=sha(code), program_bytes=len(code),
                        guest_observations={k:hex(v) for k,v in after.items()},
                        pixels=dict(width=w,height=h,rgb_sha256=sha(data),center_in_rect=mid,
                                    top_left=corner,distinct=len(set(zip(data[::3],data[1::3],data[2::3])))),
                        vram0_sha256=sha(raw0), vram1_sha256=sha(raw1),
                        start_written=hex(op), destination_pitch_pixels=pitch,
                        x_pixman_override=pixman, raw_vm_and_frame_match_host_oracle=True)
    except (FileNotFoundError,OSError,RuntimeError,ValueError,TimeoutError) as e:
        raise RuntimeError(f"{label}: {e}; QEMU stderr: {logs.read_text()[:3000]}") from e
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("qmp_helper",type=Path)
    p.add_argument("--qemu",default="qemu-system-sh4")
    p.add_argument("--qemu-data")
    p.add_argument("--binutils-prefix",default="sh4-linux-gnu-")
    a=p.parse_args()
    require(read_sha(a.qmp_helper)==HELPER_PIN,"not the frozen GENESIS 002 monitor helper")
    qmp_type=runpy.run_path(str(a.qmp_helper))["QMP"]
    binary=subprocess.check_output(["which",a.qemu],text=True).strip()
    bin_sha=read_sha(binary)
    require(bin_sha==MODEL_PINS["deb13_10.0.13"],"different VM build, not this pinned control")
    version=subprocess.check_output([a.qemu,"--version"],text=True).splitlines()[0]
    build_version=subprocess.check_output([a.binutils_prefix+"as","--version"],text=True).splitlines()[0]
    with tempfile.TemporaryDirectory(prefix="mf7-r2d-video-",dir=os.environ.get("TMPDIR")) as tmp:
        cases={c[0]:run_case(a,qmp_type,Path(tmp),c) for c in CASES}
    draw, skipped, swapped, zero, fallback = [cases[c[0]] for c in CASES]
    require(draw["pixels"]==fallback["pixels"] and draw["pixels"]!=skipped["pixels"] and
            skipped["pixels"]==zero["pixels"] and swapped["pixels"]!=draw["pixels"] and
            swapped["vram0_sha256"]==draw["vram0_sha256"],
            "replay edge controls did not distinguish initiation, pitch and scanout")
    print(json.dumps(dict(benchmark="authored cold R2D full-system QEMU, genuine guest SM501 draws",
                          qemu_version=version,qemu_executable_sha256=bin_sha,binutils=build_version,
                          qmp_helper_sha256=HELPER_PIN,baseline=BASELINE, cases=cases,
                          opened_oem_image=False,system_service_registered=False,atlas_frame=False,
                          oem_pixels_observed=False,iso_created=False,
                          release="NO_GO"),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
