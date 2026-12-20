#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Call OMEGA 014's integer cooperative component from freestanding GNU C."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
BASE_RUNNER = HERE.parent / "sh4/sh4_context_014.py"
COMPONENT = HERE.parent / "sh4/sh4_coop_014.S"
PINS = {
    "runner": "fd6954729bf5ddaa5cd0de8577ff09713faa50f8806c788b4fe786fe1e48f5d7",
    "component": "05f41ed9cb111c55d80a984dacc9f61e0a0ead8131bc503712dd448055dc944a",
    "usr/bin/sh4-linux-gnu-gcc-14": "3e84fa1bd4dc35ffab8f584ea5d5146757fee4261e14bbfff7136fb7875edcf7",
    "usr/libexec/gcc-cross/sh4-linux-gnu/14/cc1": "b842940b5207f2dcdbb18b821dfcf0279e5673fda99fc48ab6face6d7045aa25",
}
CC_ARGS = ("-S", "-m4-nofpu", "-ml", "-ffreestanding", "-fno-builtin", "-fno-pic", "-fno-pie",
           "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
           "-fno-optimize-sibling-calls", "-fno-ident", "-Wall", "-Wextra", "-Werror")
SOURCES = ("sh4_c_abi_014.c", "sh4_c_abi_014.ld", "sh4_c_abi_014_start.S", "sh4_c_abi_014.py")
BASE = "288cf80cd6c202a3af82839ab9ba3f97dd750842"
MAGIC, FORMAT, MAIL = 0x34314143, 0x000e0001, 0x0c00c000
N = 8
WIDTH = 20
TOPS = (0xac010000, 0xac012000, 0xac014000)
PHYS = 0xa0000000


def require(condition, why):
    if not condition:
        raise ValueError(why)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def path_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def base():
    require(path_sha(BASE_RUNNER) == PINS["runner"] and
            path_sha(COMPONENT) == PINS["component"], "frozen OMEGA 014 lane input changed")
    spec = importlib.util.spec_from_file_location("_sh4_context_for_c_abi_014", BASE_RUNNER)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def expected(seed):
    require(seed in (24, 25), "synthetic seed outside declared controls")
    # Independently predetermined explicit schedule and sums.
    return [(1, 0, 19), (2, 1, seed), (3, 2, 37), (4, 0, 162),
            (5, 1, seed+182), (6, 1, seed+199), (7, 2, 258), (8, 0, 500)]


def validate_rows(rows):
    require(len(rows) == N, "incorrect observation count")
    for event, actor, value, addr, sp in rows:
        require(1 <= event <= N and 0 <= actor < len(TOPS), "invalid event or stack owner")
        top = TOPS[actor]
        require(top-256 < sp <= addr < top and addr % 4 == sp % 4 == 0,
                "C local address or SP outside the producing task's private stack")
    for sequence in ((1, 4, 8), (2, 5), (3, 7)):
        require(len({rows[n-1][3] for n in sequence}) == 1, "live local moved across handoff")
    return [tuple(row[:3]) for row in rows]


def build(api, tools, env, compiler, directory, opt, seed):
    api.check_cmd([compiler, *CC_ARGS, opt, f"-DA14_MARKER={seed}", HERE / SOURCES[0],
                   "-o", "body.s"], env, directory)
    for source, out in ((HERE / SOURCES[2], "startup.o"), ("body.s", "body.o"),
                        (COMPONENT, "coop.o")):
        api.check_cmd([tools["sh4-linux-gnu-as"], "-little", "--isa=sh4", source, "-o", out],
                      env, directory)
    api.check_cmd([tools["sh4-linux-gnu-ld"], "-EL", "-T", HERE / SOURCES[1],
                   "startup.o", "body.o", "coop.o", "-o", "program.elf"], env, directory)
    syms = api.check_cmd([tools["sh4-linux-gnu-nm"], "--defined-only", "program.elf"], env, directory)
    addresses = {name: int(loc, 16) for loc, _, name in map(str.split, syms.decode("ascii").splitlines())}
    api.check_cmd([tools["sh4-linux-gnu-objcopy"], "-O", "binary", "-j", ".text",
                   "program.elf", "program.bin"], env, directory)
    code = (directory/"program.bin").read_bytes()
    require(addresses["_start"] == 0xa0000000 and 256 < len(code) < 4096 and
            0xa0000000 <= addresses["fixture_hold"] < 0xa0000000+len(code), "link extent differs")
    flash = directory/"program.pflash"
    blob = code.ljust(16 << 20, b"\xff")
    flash.write_bytes(blob)
    return flash, addresses["fixture_hold"], {
        "generated_assembly_sha256": path_sha(directory/"body.s"),
        "program_sha256": sha(code), "program_size": len(code), "flash_sha256": sha(blob)}


def run_guest(api, binary, qdata, env, folder, flash, held, reset):
    dump = folder/"observe.bin"
    extent = 16 + 16 + N*WIDTH + 16
    args = [binary, "-L", qdata, "-M", "r2d", "-S", "-nodefaults", "-nic", "none",
            "-display", "none", "-serial", "none", "-monitor", "none", "-qmp", "stdio",
            "-drive", f"if=pflash,index=0,format=raw,readonly=on,file={flash}"]
    trace = folder/"qemu.stderr"
    with trace.open("wb") as error:
        proc = subprocess.Popen([str(a) for a in args], env=env, cwd=folder,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=error)
        try:
            qmp = api.Monitor(proc)
            require(qmp.pc() == reset and not qmp.do("query-status")["running"], "unexpected cold reset")
            require(qmp.dump(0, 64, dump) == flash.read_bytes()[:64], "incorrect program mapping")
            require(qmp.dump(MAIL-16, extent, dump) == bytes(extent), "initial report not empty")
            for top in TOPS:
                require(qmp.dump(top-PHYS-256, 260, dump) == bytes(260), "initial stack not clean")
            qmp.do("cont")
            for _ in range(150):
                if qmp.dump(MAIL, 4, dump) == struct.pack("<I", MAGIC):
                    break
                time.sleep(0.01)
            else:
                raise ValueError("C workload did not reach completion")
            qmp.do("stop")
            require(qmp.pc() in (held, held+2), "wrong C program end state")
            box = qmp.dump(MAIL-16, extent, dump)
            require(box[:16] == box[-16:] == bytes(16), "mailbox boundary disturbed")
            require(struct.unpack_from("<4I", box, 16) == (MAGIC, N*WIDTH, FORMAT, N),
                    "wrong C mailbox header")
            for actor, top in enumerate(TOPS):
                guard = qmp.dump(top-PHYS-256, 260, dump)
                require(struct.unpack_from("<I", guard, 0)[0] == 0x014cb000+actor and
                        struct.unpack_from("<I", guard, 256)[0] == 0x014c7000+actor,
                        "wrong C stack ownership guards")
            qmp.do("quit")
            require(proc.wait(timeout=5) == 0, "QEMU quit failed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            proc.stdin.close()
            proc.stdout.close()
    require(trace.read_bytes() == b"", "unexpected QEMU diagnostics")
    body = box[32:-16]
    rows = list(struct.iter_unpack("<5I", body))
    semantic = validate_rows(rows)
    return semantic, {"physical_body_sha256": sha(body), "stack_and_mailbox_guards_intact": True,
                      "local_stable_across_handoffs": True, "event_rows": rows}


def run(tool_root, alt_root, cc_root):
    mod = base()
    wrapper = mod.pinned_wrapper()
    api = wrapper.load_monitor()
    root, cc_root = tool_root.resolve(), cc_root.resolve()
    tools = {n: api.executable(root, n) for n in api.PINS}
    for key in ("usr/bin/sh4-linux-gnu-gcc-14", "usr/libexec/gcc-cross/sh4-linux-gnu/14/cc1"):
        require(path_sha(cc_root / key) == PINS[key], f"unexpected compiler binary: {key}")
    compiler = cc_root/"usr/bin/sh4-linux-gnu-gcc-14"
    lib, data = root/"usr/lib/x86_64-linux-gnu", root/"usr/share/qemu"
    env = dict(os.environ, LD_LIBRARY_PATH=str(lib), LC_ALL="C", TZ="UTC")
    qemu = tools["qemu-system-sh4"]
    b_version = api.check_cmd([qemu, "--version"], env).decode().splitlines()[0]
    compiler_version = api.check_cmd([compiler, "--version"], env).decode().splitlines()[0]
    targets = (("qemu-10.0.13", qemu, data, env, b_version, api.PINS["qemu-system-sh4"], 0xa0000000),
               ("qemu-11.1.4", *wrapper.comparison_tools(alt_root, lib, env, api), 0))
    runs, negative = {}, {}
    reference_code = {}
    for (target, emulator, qdata, qenv, version, pin, reset) in targets:
        for opt in ("-O0", "-O2"):
            for seed in (25, 24):
                with tempfile.TemporaryDirectory(prefix="omega014-abi-") as name:
                    tmp = Path(name)
                    flash, held, build_receipt = build(api, tools, env, compiler, tmp, opt, seed)
                    semantic, observation = run_guest(api, emulator, qdata, qenv, tmp, flash, held, reset)
                    require(path_sha(flash) == build_receipt["flash_sha256"], "authored flash modified")
                label = f"{target}/{opt}"
                runs[f"{label}/{seed}"] = {**build_receipt, **observation, "qemu_version": version,
                    "qemu_executable_sha256": pin, "matches_semantic_oracle": semantic == expected(seed)}
                if seed == 25:
                    original = semantic
                    if target == "qemu-10.0.13":
                        reference_code[opt] = build_receipt["program_sha256"]
                else:
                    edits = [a[:2] for a, b in zip(original, semantic, strict=True)
                             if a != b and a[:2] == b[:2] and a[2] - b[2] == 1]
                    negative[label] = {"actor_a_values_changed": edits, "stale_oracle_rejected": semantic != original,
                                       "scoped_expected_delta": edits == [(2, 1), (5, 1), (6, 1)]}
    return {
        "schema": "omega014-sh4-gnu-c-abi-v1", "base_commit": BASE, "live_ce_run": False,
        "gates_promoted": [], "release": "BLOCKER 001 / NO_GO",
        "scope": "authored integer-only cooperative calls, stacks and GNU C ABI",
        "compiler_version": compiler_version, "toolchain_pins": PINS,
        "source_sha256": {f: path_sha(HERE/f) for f in SOURCES},
        "routes": 0, "events_per_session": N, "fresh_emulator_runs": len(runs),
        "optimization_profiles_distinct_machine_code": reference_code["-O0"] != reference_code["-O2"],
        "all_documented_words_matched": all(x["matches_semantic_oracle"] for x in runs.values()),
        "all_negative_controls_detected": all(x["scoped_expected_delta"] and x["stale_oracle_rejected"]
                                              for x in negative.values()),
        "runs": runs, "negative": negative,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain-root", type=Path, required=True)
    parser.add_argument("--comparison-root", type=Path, required=True)
    parser.add_argument("--cc-root", type=Path, required=True)
    parser.add_argument("--require-full-match", action="store_true")
    args = parser.parse_args()
    try:
        result = run(args.toolchain_root, args.comparison_root, args.cc_root)
        print(json.dumps(result, indent=2, sort_keys=True))
        if args.require_full_match and not all(result[k] for k in (
                "optimization_profiles_distinct_machine_code", "all_documented_words_matched",
                "all_negative_controls_detected")):
            parser.exit(3, "authored GNU C ABI comparison differed\n")
    except (KeyError, OSError, subprocess.SubprocessError, ValueError) as error:
        parser.exit(2, f"authored C ABI comparison not confirmed: {error}\n")


if __name__ == "__main__":
    main()
