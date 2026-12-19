#!/usr/bin/env python3
"""Compare genuine QEMU R2D reset and -kernel loader; no OEM code or media."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import runpy
from struct import unpack
import subprocess
import tempfile
import time

HELPER_SHA = "7e0dd5f65e8572e1a9ff1f3c50f39ae4386e27c4afe449a39f16103b35ce4191"
PATTERN, DONE = 0x273A5C61, 0x42335343
FIELDS = ("BCR1", "BCR2", "MCR", "SR", "VBR", "MMUCR", "RTCSR",
          "readback_P2", "readback_P1", "post_push_R15", "done")


def digest(b):
    return sha256(b).hexdigest()


def hex8(i):
    return f"0x{i:08X}"


def require(q, message):
    if not q:
        raise RuntimeError(message)


def build(args, tmp, src):
    stem = args.binutils_prefix
    o, elf, binary, flash = (tmp/name for name in ("o", "elf", "flat", "flash"))
    steps = [(stem+"as", "-little", "--isa=sh4", str(src), "-o", str(o)),
             (stem+"ld", "-EL", "-Ttext=0xa0000000", "--entry=_start", str(o), "-o", str(elf)),
             (stem+"objcopy", "-O", "binary", "-j", ".text", str(elf), str(binary))]
    for step in steps:
        subprocess.run(step, check=True, timeout=30)
    code = binary.read_bytes()
    require(90 < len(code) < 2048, "unexpected diagnostic size")
    flash.write_bytes(code.ljust(16 * 1024 * 1024, bytes([255])))
    return binary, flash, code


def observe(args, tmp, qmp_cls, label, boot_opts):
    dump, err = (tmp/(label+"-"+name) for name in ("dump", "stderr"))
    command = [args.qemu, "-M", "r2d", "-S", "-nodefaults", "-nic", "none", "-display", "none",
               "-serial", "none", "-monitor", "none", "-qmp", "stdio", *boot_opts]
    if args.qemu_data:
        command += ["-L", args.qemu_data]
    with err.open("wb") as out:
        vm = subprocess.Popen(command, stdout=subprocess.PIPE, stdin=subprocess.PIPE, stderr=out)
    try:
        with qmp_cls(vm) as q:
            first_pc = int(q.pc(),16)
            pa = 0x0D4F17DC
            prior = unpack("<I", q.dump(pa,4,dump))[0]
            q.do("cont")
            for _ in range(200):
                values = unpack("<11I", q.dump(0x0C004000,44,dump))
                if values[-1] == DONE:
                    break
                time.sleep(.01)
            require(values[-1] == DONE, "authored diagnostic did not finish")
            q.do("stop")
            witness = unpack("<I",q.dump(pa,4,dump))[0]
            r = dict(zip(FIELDS,values))
            require(prior != PATTERN and r["readback_P2"] == r["readback_P1"] == witness == PATTERN
                    and r["post_push_R15"] == 0xAD4F17DC, "Area3 witness")
            return dict(first_pc=hex8(first_pc), measurements={key:hex8(v) for key,v in r.items()},
                        DRAMTP_BCR1=(r["BCR1"] >> 2) & 7, A3SZ_BCR2=(r["BCR2"] >> 6) & 3,
                        area3_stack_address_physical=hex8(pa), physical_ram_before_guest=hex8(prior),
                        physical_ram_after_guest=hex8(witness), guest_BSC_written=False)
    except (OSError, ValueError, TimeoutError, RuntimeError) as e:
        raise RuntimeError(f"{label}: {e}; QEMU stderr: {err.read_text()}") from e
    finally:
        vm.terminate()
        try:
            vm.wait(timeout=3)
        except subprocess.TimeoutExpired:
            vm.kill()
            vm.wait()


def main():
    default = Path(__file__).resolve().parent.parent/"genesis_002"/"emulation.py"
    p = ArgumentParser(description=__doc__)
    p.add_argument("--qemu",default="qemu-system-sh4")
    p.add_argument("--qemu-data")
    p.add_argument("--binutils-prefix",default="sh4-linux-gnu-")
    p.add_argument("--qmp-helper",type=Path,default=default)
    a = p.parse_args()
    require(digest(a.qmp_helper.read_bytes())==HELPER_SHA,"wrong GENESIS002 QMP helper")
    qmp_cls = runpy.run_path(str(a.qmp_helper))["QMP"]
    src = Path(__file__).with_name("reset.area3.S")
    with tempfile.TemporaryDirectory(prefix="r2d-area3-") as tmp:
        tmp=Path(tmp)
        binary, flash, code = build(a,tmp,src)
        cold = observe(a,tmp,qmp_cls,"pflash_reset",
                       ["-drive",f"if=pflash,index=0,format=raw,readonly=on,file={flash}"])
        linux = observe(a,tmp,qmp_cls,"linux_loader",["-kernel",str(binary)])
    require(cold["first_pc"]=="0xA0000000" and linux["first_pc"]=="0xAC800000",
            "QEMU selected a different start route")
    require(cold["DRAMTP_BCR1"]==0 and linux["DRAMTP_BCR1"]==2 and
            cold["A3SZ_BCR2"]==0 and linux["A3SZ_BCR2"]==3,"BSC values differ; reassess experimentally")
    require(cold["measurements"]["MCR"]==linux["measurements"]["MCR"]=="0x00000000",
            "MCR model differs; see matching QEMU source")
    print(json.dumps(dict(scope="authored reset fixture in QEMU only; no OEM images or CE",
        qemu=subprocess.check_output([a.qemu,"--version"],text=True).splitlines()[0],
        assembler=subprocess.check_output([a.binutils_prefix+"as","--version"],text=True).splitlines()[0],
        source_sha256=digest(src.read_bytes()), assembly_text_sha256=digest(code),
        assembly_text_size=len(code), pflash_cold=cold, linux_kernel_loader=linux,
        requires_questionable_siemens_values=False,
        physical_sdram_initialization_proved=False, authentic_ce_boot=False),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
