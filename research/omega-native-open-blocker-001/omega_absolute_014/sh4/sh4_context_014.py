#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise three ordinary SH-4 stacks on stock R2D, using only authored code."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time

BASE = "288cf80cd6c202a3af82839ab9ba3f97dd750842"
SELF = Path(__file__).resolve()
SOURCE = SELF.with_suffix(".S")
COMPONENT = SELF.with_name("sh4_coop_014.S")
PREVIOUS = SELF.parents[2] / "omega_absolute_012" / "sh4" / "sh4_macw_012.py"
PREVIOUS_SHA = "cf7c447f8ae6d9bd84f5bbf326bcbaddc5615d7a2c0b99895bc7eda76a255b78"
MASK = 0xffffffff
PFLASH = 0xa0000000
SDRAM_ALIAS = 0xa0000000
MAIL, CONTEXTS = 0x0c00c000, 0x0c01c000
TOPS = {"m": 0xac010000, "a": 0xac012000, "b": 0xac014000}
GUARDS = {"m": 97, "a": 103, "b": 109}
# Ordered independent schedule: two first dispatches, nine cooperative
# transfers, two nested returns, followed by main's final top-of-stack read.
EVENTS = (
    ("m", "local", 0), ("a", "nested", 0), ("m", "local", 0),
    ("a", "nested", 0), ("b", "nested", 0), ("a", "nested", 0),
    ("a", "top", 77), ("b", "nested", 0), ("m", "local", 0),
    ("b", "nested", 0), ("b", "top", 91), ("m", "local", 0),
    ("m", "top", 0),
)
FIELDS = ("id", "return-slot", "sp", "local-word", "pr", *(f"r{i}" for i in range(8, 15)))
FINAL_OFFSETS = {"m": 36, "a": 32, "b": 32}
FINAL_RETURNS = {"m": "resume_m9", "a": "resume_a7", "b": "resume_b11"}
STACK_BOTTOM = 224
MARKER, FORMAT, FLASH_N = 0x34585443, 0x000e0000, 16 << 20
BODY_N = 4 * len(EVENTS) * len(FIELDS)
NEGATIVE_DELTA = {*(f"event/{i:02}/r11" for i in (2, 4, 6, 7)), "saved/a/r11"}


def require(cond, message):
    if not cond:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned_wrapper():
    require(sha(PREVIOUS.read_bytes()) == PREVIOUS_SHA, "pinned 012 toolchain wrapper changed")
    spec = importlib.util.spec_from_file_location("_omega012_tools_for_014", PREVIOUS)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def registers(task, marker):
    require(task in TOPS and marker in (25, 24), "outside the closed authored register fixtures")
    seed = {"m": -40, "a": 22, "b": 42}[task]
    words = [(seed + step) & MASK for step in range(7)]
    if task == "a":
        words[3] = marker
    return words


def expected(syms, marker):
    """Independent model of the event schedule and private stack ownership."""
    out = {}
    for event, (task, depth, return_value) in enumerate(EVENTS, 1):
        top = TOPS[task]
        if depth == "top":
            sp, word = top, GUARDS[task]
        elif depth == "local":
            sp, word = top - 4, 81
        else:
            sp, word = top - 8, {"a": 41, "b": 51}[task]
        values = (event, return_value, sp, word, syms[f"mark_{task}{event}"],
                  *registers(task, marker))
        out.update({f"event/{event:02}/{name}": value
                    for name, value in zip(FIELDS, values, strict=True)})
    for task, top in TOPS.items():
        out[f"saved/{task}/sp"] = top - FINAL_OFFSETS[task]
        out.update({f"saved/{task}/r{i}": value
                    for i, value in enumerate(registers(task, marker), 8)})
        out[f"saved/{task}/pr"] = syms[FINAL_RETURNS[task]]
        out[f"guard/{task}/bottom"] = GUARDS[task] + 32
        out[f"guard/{task}/top"] = GUARDS[task]
    return out


def event_fields():
    return tuple(f"event/{event:02}/{name}"
                 for event in range(1, len(EVENTS) + 1) for name in FIELDS)


def decode_words(raw, fields):
    require(len(raw) == 4 * len(fields), "observation extent mismatch")
    return dict(zip(fields, struct.unpack(f"<{len(fields)}I", raw), strict=True))


def delta(before, after):
    require(before.keys() == after.keys(), "two runs emitted different fields")
    return {key for key in before if before[key] != after[key]}


def setup(monitor, tools, env, folder, marker):
    require(marker in (25, 24), "outside the closed authored input fixtures")
    include = f".set TASK_A_R11,{marker}\n".encode("ascii")
    (folder / "context_input.inc").write_bytes(include)
    for name, src in (("fixture.o", SOURCE), ("coop.o", COMPONENT)):
        monitor.check_cmd([tools["sh4-linux-gnu-as"], "-little", "--isa=sh4",
                           src, "-o", name], env, folder)
    monitor.check_cmd([tools["sh4-linux-gnu-ld"], "-EL", "-Ttext=0xa0000000",
                       "--entry=_start", "fixture.o", "coop.o", "-o", "fixture.elf"], env, folder)
    nm = monitor.check_cmd([tools["sh4-linux-gnu-nm"], "--defined-only",
                            "fixture.elf"], env, folder)
    syms = {n: int(a, 16) for a, _, n in map(str.split, nm.decode("ascii").splitlines())}
    monitor.check_cmd([tools["sh4-linux-gnu-objcopy"], "-O", "binary", "-j", ".text",
                      "fixture.elf", "fixture.bin"], env, folder)
    code = (folder / "fixture.bin").read_bytes()
    require(256 < len(code) < 1024 and syms["_start"] == PFLASH and
            PFLASH <= syms["fixture_hold"] < PFLASH + len(code), "fixture link contract differs")
    from_file = code.ljust(FLASH_N, b"\xff")
    flash = folder / "fixture.flash"
    flash.write_bytes(from_file)
    return flash, syms, {"binary_bytes": len(code), "binary_sha256": sha(code),
                         "flash_sha256": sha(from_file), "input_sha256": sha(include)}


def capture(api, qemu, data, env, directory, flash, syms, initial, options):
    saved = directory / "ordinary-sdram.bin"
    args = [qemu, "-L", data, "-M", "r2d", "-S", "-nodefaults", "-nic", "none",
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-qmp", "stdio", "-drive",
            f"if=pflash,index=0,format=raw,readonly=on,file={flash}", *options]
    extent = 16 + 16 + BODY_N + 16  # header plus leading and trailing outer guards
    stack_ranges = {task: (t - SDRAM_ALIAS - STACK_BOTTOM, STACK_BOTTOM + 4)
                    for task, t in TOPS.items()}
    qemu_err = directory / "qemu.stderr"
    with qemu_err.open("wb") as stderr:
        proc = subprocess.Popen([str(arg) for arg in args], cwd=directory, env=env,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr)
        try:
            client = api.Monitor(proc)
            pc = client.pc()
            require(pc == initial and not client.do("query-status")["running"],
                    "cold authored board not at expected paused reset")
            require(client.dump(0, 64, saved) == flash.read_bytes()[:64],
                    "authored fixture PFlash is not mapped")
            cpu = re.findall(r"\b(sh775[01]r)-superh-cpu\b",
                             client.do("human-monitor-command", **{"command-line": "info qom-tree"}))
            require(len(cpu) == 1, "R2D CPU not unambiguously observed")
            for address, size in ((MAIL - 16, extent), (CONTEXTS, 12), *stack_ranges.values()):
                require(client.dump(address, size, saved) == bytes(size), "initial SDRAM not clean")
            client.do("cont")
            for _ in range(150):
                if client.dump(MAIL, 4, saved) == struct.pack("<I", MARKER):
                    break
                time.sleep(0.01)
            else:
                raise ValueError("authored fixture did not complete")
            client.do("stop")
            pc_after = client.pc()
            hold = syms["fixture_hold"]
            require(pc_after in (hold, hold + 2), "not held in authored loop")
            mailbox = client.dump(MAIL - 16, extent, saved)
            require(mailbox[:16] == mailbox[-16:] == bytes(16), "mailbox guard bands touched")
            require(struct.unpack_from("<4I", mailbox, 16) == (MARKER, BODY_N, FORMAT, len(EVENTS)),
                    "guest completion dimensions differ")
            body = mailbox[32:-16]
            values = decode_words(body, event_fields())
            contexts = client.dump(CONTEXTS, 12, saved)
            for (task, top), pointer in zip(TOPS.items(), struct.unpack("<3I", contexts), strict=True):
                address, size = stack_ranges[task]
                stack = client.dump(address, size, saved)
                require(top - 96 <= pointer <= top - 32 and pointer % 4 == 0,
                        "observed saved frame lies outside its own reserved stack")
                rel = pointer - top + STACK_BOTTOM
                values[f"saved/{task}/sp"] = pointer
                values.update(decode_words(stack[rel:rel + 32],
                              (*(f"saved/{task}/r{i}" for i in range(8, 15)), f"saved/{task}/pr")))
                values[f"guard/{task}/bottom"] = struct.unpack_from("<I", stack, 0)[0]
                values[f"guard/{task}/top"] = struct.unpack_from("<I", stack, STACK_BOTTOM)[0]
            client.do("quit")
            require(proc.wait(timeout=5) == 0, "QEMU quit failed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            proc.stdin.close()
            proc.stdout.close()
    require(qemu_err.read_bytes() == b"", "unexpected emulator diagnostics")
    packed = struct.pack(f"<{len(values)}I", *values.values())
    return values, {"cpu": cpu[0], "initial_pc": f"0x{pc:08x}", "hold_label": f"0x{hold:08x}",
                    "observation_bytes": len(packed), "observation_sha256": sha(packed),
                    "mailbox_body_sha256": sha(body), "initial_sdram_zero": True,
                    "mailbox_guards_intact": True, "authored_flash_mapped": True}


def run(root, alt_root):
    previous = pinned_wrapper()
    api = previous.load_monitor()
    root = root.resolve()
    tools = {name: api.executable(root, name) for name in api.PINS}
    lib, data = root / "usr/lib/x86_64-linux-gnu", root / "usr/share/qemu"
    require(lib.is_dir() and data.is_dir(), "isolated toolchain extraction incomplete")
    env = dict(os.environ, LD_LIBRARY_PATH=str(lib), LC_ALL="C", TZ="UTC")
    binary = tools["qemu-system-sh4"]
    version = api.check_cmd([binary, "--version"], env).decode().splitlines()[0]
    require("10.0.13" in version, "unexpected baseline QEMU version")
    pin = api.PINS["qemu-system-sh4"]
    profiles = [
        ("qemu-10.0.13-sh7751r", binary, data, env, version, pin, PFLASH, "sh7751r", ()),
        ("qemu-10.0.13-sh7750r", binary, data, env, version, pin, PFLASH, "sh7750r",
         ("-cpu", "sh7750r")),
        ("qemu-10.0.13-single-insn-tcg", binary, data, env, version, pin, PFLASH, "sh7751r",
         ("-accel", "tcg,one-insn-per-tb=on")),
    ]
    if alt_root is not None:
        profiles.append(("qemu-11.1.4-sh7751r", *previous.comparison_tools(alt_root, lib, env, api),
                         0, "sh7751r", ()))
    runs, controls, witnesses = {}, {}, {}
    for profile, qemu, qdata, run_env, ver, digest, initial, cpu, opts in profiles:
        for variant, marker in (("reference", 25), ("changed-task-a-r11", 24)):
            with tempfile.TemporaryDirectory(prefix="omega014-sh4-") as tmp:
                directory = Path(tmp)
                flash, syms, specimen = setup(api, tools, env, directory, marker)
                oracle = expected(syms, marker)
                observed, notes = capture(api, qemu, qdata, run_env, directory, flash, syms, initial, opts)
                require(notes["cpu"] == cpu and sha(flash.read_bytes()) == specimen["flash_sha256"],
                        "incorrect CPU or modified read-only authored flash")
            differences = sorted(delta(oracle, observed))
            runs[f"{profile}/{variant}"] = dict(notes, fixture=specimen, qemu_version=ver,
                qemu_executable_sha256=digest, readonly_flash_unchanged=True,
                matching_words=len(oracle)-len(differences), mismatch_keys=differences)
            if variant == "reference":
                baseline, evidence = oracle, observed
                if profile == profiles[0][0]:
                    select = ("event/01/sp", "event/02/sp", "event/05/sp", "event/07/return-slot",
                              "event/11/return-slot", "event/13/sp", "saved/a/pr", "saved/b/pr")
                    witnesses = {field: f"0x{observed[field]:08x}" for field in select}
            else:
                intended, actual = delta(baseline, oracle), delta(evidence, observed)
                controls[profile] = {"expected_changed_keys": sorted(NEGATIVE_DELTA),
                                     "oracle_changed_keys": sorted(intended),
                                     "observed_changed_keys": sorted(actual),
                                     "baseline_oracle_rejected": bool(delta(baseline, observed)),
                                     "exact_delta": intended == actual == NEGATIVE_DELTA}
    return {"schema": "omega014-sh4-coop-context-v1", "base_commit": BASE,
            "evidence_level": "authored-architecture-only",
            "release": "BLOCKER 001 / NO_GO", "gates_promoted": [],
            "live_ce_run": False, "system_exceptions_tested": False,
            "os_context_credit": False, "scope": "integer cooperative freestanding contexts",
            "events": len(EVENTS), "ordinary_handoffs": 9, "separate_stacks": len(TOPS),
            "observed_words_per_run": len(oracle), "fresh_emulator_runs": len(runs),
            "all_documented_words_matched": all(not x["mismatch_keys"] for x in runs.values()),
            "all_negative_controls_detected": all(x["exact_delta"] and x["baseline_oracle_rejected"]
                                                  for x in controls.values()),
            "runs": runs, "controls": controls, "public_witnesses": witnesses,
            "sources": {"component_asm_sha256": sha(COMPONENT.read_bytes()),
                        "fixture_asm_sha256": sha(SOURCE.read_bytes()),
                        "runner_sha256": sha(SELF.read_bytes()), "pinned_012_wrapper_sha256": PREVIOUS_SHA}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain-root", required=True, type=Path)
    parser.add_argument("--comparison-root", type=Path)
    parser.add_argument("--require-full-match", action="store_true")
    options = parser.parse_args()
    try:
        receipt = run(options.toolchain_root, options.comparison_root)
        print(json.dumps(receipt, indent=2, sort_keys=True))
        if options.require_full_match and not (receipt["all_documented_words_matched"] and
                                               receipt["all_negative_controls_detected"]):
            parser.exit(3, "documented integer context scope differs\n")
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"authored SH-4 context experiment not confirmed: {exc}\n")


if __name__ == "__main__":
    main()
