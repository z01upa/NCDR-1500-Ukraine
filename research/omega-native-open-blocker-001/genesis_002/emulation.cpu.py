#!/usr/bin/env python3
"""Exact SH-4 reset/privilege/exception controls for the authored probe firmware."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time

from emulation import QMP, output, sha

CASES = {1: "aligned_user_p0", 2: "trapa_0x19", 3: "odd_word_read",
         4: "odd_user_p0", 5: "odd_user_p4", 6: "aligned_user_p4"}
FIELDS = ("EXPEVT", "TEA", "TRA", "SPC", "SSR", "SR", "VBR", "VBR_offset_256", "outcome")


def case(args, path, case_id):
    prefix = args.binutils_prefix
    o, elf, code, flash, dump, err = (path / s for s in ("case.o", "case.elf", "text", "test.pflash", "dump", "qerr"))
    commands = [
        [prefix + "as", "-little", "--isa=sh4", "--defsym", f"CASE={case_id}",
         str(Path(__file__).with_name("emulation.cpu.S")), "-o", str(o)],
        [prefix + "ld", "-EL", "-Ttext=0xa0000000", "--entry=_start", str(o), "-o", str(elf)],
        [prefix + "objcopy", "-O", "binary", "-j", ".text", str(elf), str(code)]
    ]
    for c in commands:
        subprocess.run(c, check=True)
    image = code.read_bytes()
    flash.write_bytes(image.ljust(16 * 1024 * 1024, b"\xff"))
    cmd = [args.qemu, "-M", "r2d", "-nodefaults", "-nic", "none", "-S", "-serial", "none",
           "-display", "none", "-monitor", "none", "-qmp", "stdio", "-drive",
           f"if=pflash,index=0,readonly=on,format=raw,file={flash}"]
    if args.qemu_data:
        cmd += ["-L", args.qemu_data]
    with err.open("wb") as log:
        vm = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log)
    try:
        with QMP(vm) as q:
            pc_start = q.pc()
            assert pc_start == "0xa0000000"
            q.do("cont")
            for _ in range(150):
                x = struct.unpack("<9I", q.dump(0x0c003000, 36, dump))
                if x[-1]:
                    break
                time.sleep(0.01)
            q.do("stop")
            pc_end = q.pc()
            return {"case": case_id, "author_text_sha256": sha(image), "reset_pc": pc_start,
                    "terminal_pc": pc_end, "register_observations": dict(zip(FIELDS, x))}
    except (AssertionError, RuntimeError, TimeoutError) as exc:
        raise RuntimeError(f"{exc}; QEMU stderr: {err.read_text()}") from exc
    finally:
        vm.terminate()
        try:
            vm.wait(timeout=3)
        except subprocess.TimeoutExpired:
            vm.kill()
            vm.wait()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qemu", default="qemu-system-sh4")
    p.add_argument("--qemu-data")
    p.add_argument("--binutils-prefix", default="sh4-linux-gnu-")
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as t:
        trials = {name: case(args, Path(t), i) for i, name in CASES.items()}
    r = {k:v["register_observations"] for k,v in trials.items()}

    def user_address_error(key, spc, tea):
        v = r[key]
        return (v["outcome"], v["EXPEVT"], v["SPC"], v["TEA"], v["SSR"],
                v["VBR"], v["VBR_offset_256"]) == (1, 0xe0, spc, tea, 0xf0, 0x1000, 1)

    # Establish the controls before interpreting a mismatched instruction fetch.
    assert r["aligned_user_p0"]["outcome"] == 2
    t = r["trapa_0x19"]
    assert (t["outcome"], t["EXPEVT"], t["SPC"], t["TRA"], t["SSR"], t["VBR_offset_256"]) == (1, 0x160, 0x202, 0x64, 0xf0, 1)
    user_word = user_address_error("odd_word_read", 0x202, 0x0c003401)
    result = {
        "documented_comparison": {
            "aligned_user_code_reached": True,
            "trapa_control_matches": True,
            "misaligned_word_control_matches": user_word,
            "odd_user_p0_matches_documented_address_error": user_address_error("odd_user_p0", 0x801, 0x801),
            "odd_user_p4_matches_documented_address_error": user_address_error("odd_user_p4", 0xfffffdfd, 0xfffffdfd),
            "aligned_user_p4_matches_documented_address_error": user_address_error("aligned_user_p4", 0xfffffdfc, 0xfffffdfc),
        },
        "trials": trials,
        "qemu_version": output(args.qemu, "--version").splitlines()[0],
        "execution_scope": "authored SH-4 R2D user-mode CPU conformance controls; no CE code"
    }
    print(json.dumps(result, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
