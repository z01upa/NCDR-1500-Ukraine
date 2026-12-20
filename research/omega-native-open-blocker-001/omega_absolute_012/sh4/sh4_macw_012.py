#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise authored MAC.W arithmetic on pristine, SHA-pinned QEMU.

Only a private, generated PFlash fixture is accepted; there is no option to
load OEM code, firmware or optical media. The observer never writes guest
state. It starts and stops the emulator and reads ordinary physical SDRAM.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, replace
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

BASE = "f3811485a3f76977114d70ed045037f89980812b"
SELF = Path(__file__).resolve()
SOURCE = SELF.with_suffix(".S")
PREVIOUS = SELF.parents[2] / "omega_absolute_011" / "sh4" / "sh4_conformance_011.py"
PREVIOUS_SHA = "8d8b99471439a15cc5ea9f4afd1c1a206558afd0434d5365bba7a3208d077b4f"
COMPARISON = SELF.parent / "COMPARISON-PACKAGES-012.json"
COMPARISON_SHA = "df6b2fca0c89a7d9cecba7dc8100cf0fbf5e5a20691c38523333755bc2a2735c"
RESET, MAIL, DATA, GUARD = 0xa0000000, 0x0c00b000, 0x0c018000, 16
DONE, FORMAT = 0x3257434d, 0x00020000
WORD32, WORD64 = 0xffffffff, 0xffffffffffffffff
A_MIN, A_MAX = -(1 << 31), (1 << 31) - 1
FLASH_BYTES = 16 * 1024**2
KINDS = ("same-register-flash", "same-register-sdram", "split-streams-distinct",
         "equal-addresses-distinct")
FIELDS = ("macl", "mach", "rm_delta", "rn_delta", "t")
MAIN, BYTES_NEGATIVE, MODE_NEGATIVE = "reference", "changed-second-word", "changed-saturation-mode"


@dataclass(frozen=True)
class Vector:
    name: str
    s: int
    lo: int
    hi: int
    values: tuple[int, int, int, int]


VECTORS = (
    Vector("signed-small", 0, 0, 0, (-87, 23, 17, -46)),
    Vector("unsigned-magnitude-extremes", 0, 0, 0, (-32768, 32767, -32768, -32768)),
    Vector("zero-lanes", 0, 0, 0, (0, 12345, 9123, 0)),
    Vector("low-half-carry", 0, 0xfffffffc, 0x10011, (1, 7, -5, 3)),
    Vector("low-half-borrow", 0, 0, 0x10011, (1, -7, 5, 3)),
    Vector("wrap-forward", 0, 0xfffffffd, WORD32, (2, 3, -2, 3)),
    Vector("wrap-backward", 0, 4, 0, (2, -3, 2, 3)),
    Vector("signed64-upper", 0, 0xfffffffd, 0x7fffffff, (2, 3, -2, 3)),
    Vector("signed64-lower", 0, 4, 0x80000000, (2, -3, 2, 3)),
    Vector("saturation-positive-recovery", 1, A_MAX - 6, 0, (3, 3, -2, 3)),
    Vector("saturation-negative-recovery", 1, A_MIN + 3, 0, (-2, 3, 2, 3)),
    Vector("saturation-exact-positive", 1, A_MAX - 9, 0, (3, 3, 0, 0)),
    Vector("saturation-exact-negative", 1, A_MIN + 9, 0, (-3, 3, 0, 0)),
    Vector("saturation-in-range-positive", 1, A_MAX - 10, 0, (3, 3, 0, 0)),
    Vector("saturation-in-range-negative", 1, A_MIN + 10, 0, (-3, 3, 0, 0)),
    Vector("saturation-signed-magnitude", 1, A_MIN, 0, (32767, -32768, 0, 0)),
    Vector("saturation-high-irrelevant", 1, 0x16, 0x14680200, (-2, 4, 5, 7)),
    Vector("saturation-sticky-flag", 1, -9, 1, (-1, 7, 0, 0)),
    Vector("opposite-sign-then-positive", 1, 0, 0, (-13, 7, 12, 6)),
    Vector("zero-bit-boundary", 1, 0, 0, (0, 32767, -32768, 0)),
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def signed32(v):
    v = v & WORD32
    return v - (1 << 32) if v > A_MAX else v


def step(mode, lo, hi, x, y):
    """Integer oracle independent of QEMU translate/TCG.

    Renesas §9.55 + ST/Hitachi MAC.W formula: 64-bit wrap, or saturate only
    signed MACL with MACH as the overflow indicator. Cases that actually
    clip used initial MACH=0 (or the already-set flag), avoiding the
    Renesas prose/pseudocode ambiguity for high bits of nonzero MACH.
    """
    if mode == 0:
        n = (((hi & WORD32) << 32) | (lo & WORD32)) + x * y
        n &= WORD64
        return n & WORD32, n >> 32
    require(mode == 1, "invalid saturation selection")
    n = signed32(lo) + x * y
    if n < A_MIN or A_MAX < n:
        return min(A_MAX, max(A_MIN, n)) & WORD32, 1
    return n & WORD32, hi & WORD32


def oracle(rows, read_both_before_increment=False):
    out = {}
    for row in rows:
        a, b, c, d = row.values
        for kind in KINDS:
            shared = kind.startswith("same-register")
            if kind == "equal-addresses-distinct":
                factors = ((a, a), (b, b))
            elif shared and read_both_before_increment:
                factors = ((a, a), (c, c))
            else:
                factors = ((a, b), (c, d))
            stride = 4 if shared else 2
            lo, hi = row.lo, row.hi
            for i, (x, y) in enumerate(factors, 1):
                lo, hi = step(row.s, lo, hi, x, y)
                for f, value in zip(FIELDS, (lo, hi, stride*i, stride*i, 1), strict=True):
                    out[f"{row.name}/{kind}/step-{i}/{f}"] = value
    return out


def vectors_for(case):
    if case == MAIN:
        return VECTORS
    if case == BYTES_NEGATIVE:
        a, b, c, d = VECTORS[0].values
        return (replace(VECTORS[0], values=(a, b+7, c, d)),) + VECTORS[1:]
    if case == MODE_NEGATIVE:
        target = "saturation-positive-recovery"
        return tuple(replace(x, s=0) if x.name == target else x for x in VECTORS)
    raise ValueError("unknown authored control")


def table(rows):
    lines = [f".set VECTOR_COUNT,{len(rows)}", "fixture_table:"]
    for row in rows:
        a, b, c, d = row.values
        lines.extend((f"    .long {row.s},{row.lo & WORD32:#x},{row.hi & WORD32:#x}",
                      f"    .word {a & 0xffff:#x},{b & 0xffff:#x},{c & 0xffff:#x},{d & 0xffff:#x},"
                      f"{a & 0xffff:#x},{c & 0xffff:#x}"))
    return "\n".join(lines) + "\n"


def load_monitor():
    data = PREVIOUS.read_bytes()
    require(sha(data) == PREVIOUS_SHA, "pinned 011 monitor source changed")
    spec = importlib.util.spec_from_file_location("_omega011_readonly_monitor", PREVIOUS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def setup(tools, runner, env, folder, vectors):
    literal = table(vectors)
    (folder / "vectors.inc").write_text(literal, encoding="ascii")
    runner.check_cmd([tools["sh4-linux-gnu-as"], "-little", "--isa=sh4",
                       SOURCE, "-o", "fixture.o"], env, folder)
    runner.check_cmd([tools["sh4-linux-gnu-ld"], "-EL", "-Ttext=0xa0000000",
                       "--entry=_start", "fixture.o", "-o", "fixture.elf"], env, folder)
    sym_lines = runner.check_cmd([tools["sh4-linux-gnu-nm"], "--defined-only",
                                 "fixture.elf"], env, folder).decode("ascii").splitlines()
    syms = {name: int(address, 16) for address, _, name in map(str.split, sym_lines)}
    runner.check_cmd([tools["sh4-linux-gnu-objcopy"], "-O", "binary", "-j", ".text",
                       "fixture.elf", "fixture.bin"], env, folder)
    code = (folder / "fixture.bin").read_bytes()
    require(syms.get("_start") == RESET and 256 < len(code) < 16384
            and RESET <= syms["fixture_hold"] < RESET + len(code), "invalid authored PFlash linkage")
    flash = folder / "fixture.flash"
    block = code.ljust(FLASH_BYTES, b"\xff")
    flash.write_bytes(block)
    return flash, syms["fixture_hold"], {"linked_program_bytes": len(code),
        "linked_program_sha256": sha(code), "pflash_length": len(block),
        "pflash_sha256": sha(block), "table_sha256": sha(literal.encode("ascii"))}


def capture(runner, binary, data_dir, env, folder, flash, halt, rows, opts=(), expected_pc=RESET):
    """No write/control injection: only transport, start/stop and read-only queries."""
    count = len(rows) * len(KINDS) * 2 * len(FIELDS)
    extent = 16 + 4 * count
    saved = folder / "physical.readonly"
    # All path-bearing arguments originate in the local temporary workdir or
    # are fixed inputs from the executable-pin check. No guest network.
    cmd = [binary, "-L", data_dir, "-M", "r2d", "-S", "-nodefaults",
           "-nic", "none", "-display", "none", "-serial", "none",
           "-monitor", "none", "-qmp", "stdio", "-drive",
           f"if=pflash,index=0,format=raw,readonly=on,file={flash}", *opts]
    stderr = folder / "qemu.stderr"
    with stderr.open("wb") as err:
        p = subprocess.Popen([str(v) for v in cmd], cwd=folder, env=env,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        try:
            m = runner.Monitor(p)
            initial_pc = m.pc()
            require(initial_pc == expected_pc and m.do("query-status")["running"] is False,
                    f"paused R2D reset was {initial_pc:#010x}, not exact stock observation {expected_pc:#010x}")
            require(m.dump(0, 64, saved) == flash.read_bytes()[:64],
                    "the authored reset PFlash bytes are not physically mapped")
            # Both pinned releases map the same physical PFlash at address 0,
            # but the 11.1.4 board starts with the low alias of that address.
            # Relative control flow ends in the corresponding alias of the
            # authored hold symbol without overriding guest PC.
            observed_hold = (initial_pc + (halt - RESET)) & WORD32
            tree = m.do("human-monitor-command", **{"command-line": "info qom-tree"})
            models = re.findall(r"\b(sh775[01]r)-superh-cpu\b", tree)
            require(len(models) == 1, "standalone CPU model not unambiguously observed")
            before = m.dump(MAIL - GUARD, extent + 2 * GUARD, saved)
            data_before = m.dump(DATA - GUARD, 12 + 2 * GUARD, saved)
            require(not any(before) and not any(data_before), "RAM nonzero before authored execution")
            m.do("cont")
            for _ in range(240):
                h = m.dump(MAIL, 16, saved)
                if int.from_bytes(h[:4], "little") == DONE:
                    break
                time.sleep(0.025)
            else:
                raise ValueError("authored fixture did not complete")
            m.do("stop")
            require(m.pc() in (observed_hold, observed_hold+2), "fixture did not end in its authored hold loop")
            after = m.dump(MAIL - GUARD, extent + 2 * GUARD, saved)
            final_data = m.dump(DATA - GUARD, 12 + 2 * GUARD, saved)
            a, b, c, d = rows[-1].values
            require(final_data == bytes(GUARD) + struct.pack("<6h", a, b, c, d, b, d) + bytes(GUARD),
                    "guest-copied lanes or surrounding SDRAM differ")
            require(after[:GUARD] == after[-GUARD:] == bytes(GUARD),
                    "write outside observation extent")
            require(struct.unpack("<4I", after[GUARD:GUARD+16]) == (DONE, 4*count, FORMAT, 0),
                    "guest-completed dimensions differ")
            payload = after[GUARD+16:-GUARD]
            m.do("quit")
            require(p.wait(timeout=5) == 0, "emulator did not complete quit")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)
            p.stdin.close()
            p.stdout.close()
    require(stderr.read_bytes() == b"", "unexpected emulator diagnostics")
    record = {"observed_cpu_model": models[0], "observed_result_bytes": len(payload),
        "observed_result_sha256": sha(payload), "observed_operand_scratch_sha256": sha(final_data),
        "r2d_reset_observed": True, "ordinary_ram_initially_zero": True,
        "guard_bands_unchanged": True, "completed_in_authored_hold_loop": True}
    if expected_pc != RESET:
        record.update({"observed_initial_pc": f"0x{initial_pc:08x}",
            "original_reference_initial_pc": f"0x{RESET:08x}",
            "authored_pflash_verified_at_physical_zero": True,
            "guest_pc_overridden_by_host": False,
            "authored_hold_loop_pc_alias": f"0x{observed_hold:08x}"})
    return payload, record


def compare(payload, rows):
    doc = oracle(rows)
    require(len(payload) == 4*len(doc), "captured result extent differs from oracle")
    values = dict(zip(doc, struct.unpack(f"<{len(doc)}I", payload), strict=True))
    different = Counter()
    description = []
    for k, expected in doc.items():
        if values[k] != expected:
            name, kind, phase, word = k.split("/")
            different[f"{kind}/{word}"] += 1
            description.append([k, expected, values[k]])
    read_pattern = oracle(rows, read_both_before_increment=True)
    return {"words": len(doc), "matches_documented": len(doc)-len(description),
        "documented_differences": description, "different_by_group_and_field": dict(different),
        "matches_documented_completely": values == doc,
        "matches_repeat_first_alias_model_completely": values == read_pattern}, values


def identity_samples(vals):
    def signed_result(name, kind, i):
        idx=f"{name}/{kind}/step-{i}/"
        lo, hi = vals[idx+"macl"], vals[idx+"mach"]
        v=(hi << 32) | lo
        return v-(1 << 64) if hi & (1 << 31) else v
    return {
        "unsaturated_distinct_products_accumulated": {
            k: [signed_result("signed-small", k, i) for i in (1, 2)] for k in KINDS
        },
        "positive_saturation_then_recovery": {
            k: [[vals[f"saturation-positive-recovery/{k}/step-{i}/macl"],
                 vals[f"saturation-positive-recovery/{k}/step-{i}/mach"]] for i in (1, 2)]
            for k in KINDS
        },
        "negative_saturation_then_recovery": {
            k: [[vals[f"saturation-negative-recovery/{k}/step-{i}/macl"],
                 vals[f"saturation-negative-recovery/{k}/step-{i}/mach"]] for i in (1, 2)]
            for k in KINDS
        },
    }


def run(toolchain_root, comparison_root=None):
    r = load_monitor()
    root = toolchain_root.resolve()
    tools = {name:r.executable(root, name) for name in r.PINS}
    lib, data_dir = root/"usr/lib/x86_64-linux-gnu", root/"usr/share/qemu"
    require(lib.is_dir() and data_dir.is_dir(), "exact toolchain extraction is incomplete")
    env = dict(os.environ, LD_LIBRARY_PATH=str(lib), LC_ALL="C", TZ="UTC")
    qver = r.check_cmd([tools["qemu-system-sh4"], "--version"], env).decode().splitlines()[0]
    asver = r.check_cmd([tools["sh4-linux-gnu-as"], "--version"], env).decode().splitlines()[0]
    require("10.0.13" in qver and asver.endswith("2.44"), "exact baseline executable versions")
    # Additional comparison code only loads a binary verified against a
    # frozen signed Debian package receipt, not arbitrary user executables.
    alt = comparison_tools(comparison_root, lib, env, r) if comparison_root else None
    cases, byte_delta, cfgs = {}, {}, {}
    data_vectors, observations = {}, {}
    for case in (MAIN, BYTES_NEGATIVE, MODE_NEGATIVE):
        rows = vectors_for(case)
        with tempfile.TemporaryDirectory(prefix="omega012-macw-") as loc:
            folder = Path(loc)
            flash, hold, fixture = setup(tools, r, env, folder, rows)
            payload, obs = capture(r, tools["qemu-system-sh4"], data_dir, env,
                                   folder, flash, hold, rows)
            require(obs["observed_cpu_model"] == "sh7751r", "R2D default CPU did not match observed baseline")
            verdict, values = compare(payload, rows)
            require(verdict["matches_repeat_first_alias_model_completely"] and
                    not verdict["matches_documented_completely"],
                    "known baseline changed; do not silently score or hide a new difference")
            if case == MAIN:
                for label, flags, cpu in (
                    ("standalone-r2d-sh7750r", ("-cpu", "sh7750r"), "sh7750r"),
                    ("standalone-r2d-single-insn-TCG", ("-accel", "tcg,one-insn-per-tb=on"), "sh7751r"),
                ):
                    other, o = capture(r, tools["qemu-system-sh4"], data_dir, env,
                                       folder, flash, hold, rows, opts=flags)
                    require(o["observed_cpu_model"] == cpu and other == payload,
                            "alternate documented CPU or TCG changed the evidence")
                    cfgs[label] = dict(o, byte_identical_to_reference=True, qemu=qver)
                if alt is not None:
                    aq, aqdata, aqenv, aqver, apin = alt
                    ar, aobs = capture(r, aq, aqdata, aqenv, folder, flash, hold, rows, expected_pc=0)
                    av, _ = compare(ar, rows)
                    require(av["matches_documented_completely"] or
                            av["matches_repeat_first_alias_model_completely"],
                            "new signed comparison binary unexpectedly changes the arithmetic")
                    cfgs["Debian-backports-QEMU"] = dict(aobs, qemu=aqver,
                        qemu_executable_sha256=apin, byte_identical_to_reference=ar==payload,
                        documented_word_matches=av["matches_documented"],
                        documented_differences=av["documented_differences"],
                        matches_repeat_first_alias_model=av["matches_repeat_first_alias_model_completely"])
                reference_payload = payload
                reference_vals = values
            else:
                expected_case = oracle(rows, read_both_before_increment=True)
                old = oracle(VECTORS, read_both_before_increment=True)
                expected_keys = {k for k in old if expected_case[k]!=old[k]}
                actual_keys = {k for k in reference_vals if values[k]!=reference_vals[k]}
                require(expected_keys and expected_keys==actual_keys and reference_payload!=payload,
                        "the authored input or mode negative was not independently detected")
                byte_delta[case] = {"observed_changed_word_count": len(actual_keys),
                    "exact_changed_words_independently_predicted": sorted(actual_keys),
                    "case_is_distinct_guest_run": True}
            require(sha(flash.read_bytes()) == fixture["pflash_sha256"], "readonly PFlash changed")
            cases[case] = dict(obs, fixture=fixture, program_flash_unchanged=True)
            if case == MAIN:
                observations = verdict
                data_vectors = identity_samples(values)
    return {
        "schema": "omega012-standalone-sh4-macw-v1", "base_commit": BASE,
        "scope": "authored numeric guest only, pristine R2D",
        "release": "BLOCKER 001 / NO_GO", "gates_promoted": [],
        "live_ce_run": False, "live_w32a": False, "oem_input": False,
        "system_exceptions_tested": False,
        "manual_section": "Renesas SH-4 REJ09B0318-0600 §9.55; ST/Hitachi ADCS 7182230F §13 MAC.W",
        "toolchain": {"qemu_version": qver, "assembler_version": asver,
                      "executable_sha256": r.PINS},
        "source": {"assembly_sha256": sha(SOURCE.read_bytes()),
                   "read_only_monitor_011_source_sha256": PREVIOUS_SHA},
        "vectors": len(VECTORS), "addressing_modes": list(KINDS), "sequential_macw_per_case": 2,
        "baseline": observations, "witnesses": data_vectors,
        "variants": cfgs, "reset_run_observations": cases, "mutated_controls": byte_delta,
        "fresh_emulator_runs": len(cases)+len(cfgs),
        "complete_conformance_observed": observations["matches_documented_completely"],
    }


def comparison_tools(root, default_lib, env, r):
    raw = COMPARISON.read_bytes()
    require(sha(raw) == COMPARISON_SHA, "frozen signed package receipt changed")
    manifest = json.loads(raw)
    distro = root.resolve()
    aq, aqdata = distro/"usr/bin/qemu-system-sh4", distro/"usr/share/qemu"
    require(aq.is_file() and aqdata.is_dir(), "comparison signed toolchain extraction missing")
    pin = sha(aq.read_bytes())
    require(pin == manifest["sha256_qemu_system_sh4"], "comparison QEMU is not the frozen Debian binary")
    libs = distro/"usr/lib/x86_64-linux-gnu"
    aqenv = dict(env, LD_LIBRARY_PATH=f"{libs}:{default_lib}")
    aqver = r.check_cmd([aq, "--version"], aqenv).decode().splitlines()[0]
    require(manifest["qemu_version_string"] == aqver, "comparison exact version string differs")
    return aq, aqdata, aqenv, aqver, pin


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--toolchain-root", type=Path, required=True)
    p.add_argument("--comparison-root", type=Path)
    p.add_argument("--require-full-match", action="store_true",
                   help="exit 3 if the reference documented baseline is not fulfilled, preserving the receipt")
    a = p.parse_args()
    try:
        receipt=run(a.toolchain_root,a.comparison_root)
        print(json.dumps(receipt,sort_keys=True,indent=2))
        if a.require_full_match and not receipt["complete_conformance_observed"]:
            p.exit(3, "documented arithmetic differs; inspect captured evidence\n")
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as e:
        p.exit(2, f"arithmetic component unconfirmed: {e}\n")


if __name__ == "__main__":
    main()
