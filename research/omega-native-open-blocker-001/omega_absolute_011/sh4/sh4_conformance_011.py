#!/usr/bin/env python3
"""Generic SH-4 numerical conformance on pristine QEMU; no OEM inputs.

The authored reset program only writes ordinary private RAM. Observation over
QMP stdio is physical memory readback and PC only; neither QMP nor this wrapper
writes guest memory, alters control state, simulates exceptions, or answers an
OS call. The runner has no option to load foreign programs/media.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import struct
import subprocess
import tempfile
import time

BASE = "8f8da17b0b6a5df0e9b2c189e4860fc991714601"
SOURCE = Path(__file__).with_suffix(".S")
PINS = {
    "qemu-system-sh4": "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd",
    "sh4-linux-gnu-as": "f04bd9ca808704c0a4a53294430ae80457276d57502aa8c55d010971b406543e",
    "sh4-linux-gnu-ld": "85db582f731e236d6668ed6e03c7830e05612e6ab30208b907b686ec2a8c6ac1",
    "sh4-linux-gnu-objcopy": "193a64550eaf1488ef19a02c9c1c4899f6c699b4caa7d84ed540c72d82f67f08",
    "sh4-linux-gnu-nm": "0a03bad2aeb3ef0863f08859bcff963d2dab40793abbd000c9190f3beadd9991",
}
RESET = 0xa0000000
MAIL, SCRATCH, MAC_RAM, GUARD = 0x0c00b000, 0x0c010000, 0x0c018000, 16
DONE, VERSION = 0x31433453, 0x00010000
SCRATCH_WORD, SECOND_WORD = 0xa1857ffd, 0xa9e20b75
W32, W48, W64 = (1 << 32) - 1, (1 << 48) - 1, (1 << 64) - 1
FLASH_BYTES = 16 * 1024**2
MAC_PAIRS = ((-87, 23), (17, -46))
# mode, accumulator, signed factor A, signed factor B. Boundary and adjacent
# in-range products distinguish 64-bit wrapping from 48-bit saturation.
MAC = (
    (0, 0, -87, 23), (0, 0xfffffffe, 2, 3), (0, (1 << 63) - 1, 2, 3),
    (0, -(1 << 63), -1, 1), (1, 0, -87, 23),
    (1, (1 << 47) - 5, 2, 3), (1, (1 << 47) - 7, 2, 3),
    (1, -(1 << 47) + 5, 2, -3), (1, -(1 << 47) + 6, 2, -3),
    (1, 0, 0x7fffffff, 0x7fffffff),
    (1, 0, -0x80000000, 0x7fffffff),
)
# hi/lo numerator and nonzero divisor; all fit the documented 32-bit quotient.
DIV = (
    (0, 0, 1), (0, 1, 2), (0, 7, 3), (0, W32, 1),
    (0, W32, W32), (0, W32 - 1, W32), (0, 0x80000000, 3),
    (1, 0, 2), (2, 7, 0x80000000), (0x7fffffff, W32, 0x80000000),
    (W32 - 1, W32, W32), (0x12345670, 0x89abcdef, 0x12345678),
)
ALU = (
    (0, 0, 0), (1, 0, 1), (0, 1, 31), (W32, 0, -1), (W32, 1, -31),
    (0x7fffffff, 1, -32), (0x80000000, W32, -32), (0x80000000, 1, 32),
    (0x7fffffff, W32, -33), (0x80000000, 0x80000000, -64),
    (0x80000001, 0x7ffffffe, -63), (0x12345678, 0x90abcdef, -65),
    (0xf0e1d2c3, 0x01020304, 65), (0xff007f80, 0x8000ffff, -2147483648),
    (0x00800001, 0xff0000ff, 2147483647), (1, W32, 63),
)
# Deterministic scatter covers differing low and high halves in addition to
# the enumerated edge cases. This is a non-cryptographic data generator.
AUX_SHIFTS = (-64, -33, -32, -31, -16, -2, -1, 0, 1, 7, 16, 31, 32, 33, 63, 64)


def alu_vectors():
    rows = list(ALU)
    state = 0x723413fd
    for i in range(24):
        pair = []
        for _ in range(2):
            state = (1664525 * state + 1013904223) & W32
            pair.append(state)
        rows.append((*pair, AUX_SHIFTS[i % len(AUX_SHIFTS)]))
    return tuple(rows)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def signed(value, bits):
    ring = 1 << bits
    return (value + ring // 2) % ring - ring // 2


def split(value):
    value &= W64
    return value & W32, value >> 32


def alu_words(a, b, amount):
    """Independent integer formulas, not QEMU bit-lane implementation."""
    signed_a, signed_b = signed(a, 32), signed(b, 32)
    out = [a, b, amount & W32]
    for v in (a + b, a + b + 1, a - b, a - b - 1):
        out.extend((v & W32, not 0 <= v <= W32))
    for v in (signed_a + signed_b, signed_a - signed_b):
        out.extend((v & W32, not -(1 << 31) <= v < (1 << 31)))
    out.extend((a > b, signed_a > signed_b))
    if amount < 0:
        right = 32 - (amount & 31)
        out.extend(((signed_a >> right) & W32, a >> right))
    else:
        both = (a << (amount & 31)) & W32
        out.extend((both, both))
    out.extend(((2 * a) & W32, a >= 1 << 31, (1 << 31) | (a // 2), a % 2))
    out.extend(split(signed_a * signed_b))
    out.extend(split(a * b))
    raw = a.to_bytes(4, "little")
    out.extend(((a // 65536) | ((b % 65536) * 65536),
                int.from_bytes(raw[1::-1] + raw[2:], "little"),
                int.from_bytes(raw[2:] + raw[:2], "little"),
                (a - 1) & W32, a == 1))
    return tuple(out)


ALU_FIELDS = (
    "lhs", "rhs", "count", "add0", "carry0", "add1", "carry1",
    "sub0", "borrow0", "sub1", "borrow1", "addv", "add_overflow",
    "subv", "sub_overflow", "cmp_hi", "cmp_gt", "shad", "shld",
    "rotcl", "left_out", "rotcr", "right_out", "signed_mul_lo",
    "signed_mul_hi", "unsigned_mul_lo", "unsigned_mul_hi",
    "middle_extract", "swap_b", "swap_w", "decrement", "decrement_zero",
)


def literal_table():
    groups = {
        "alu_table": alu_vectors(),
        "div_table": DIV,
        "mac_table": [(mode, *split(initial), a, b) for mode, initial, a, b in MAC],
        "alias_mac_pairs": MAC_PAIRS,
    }
    out = [f".set ALU_COUNT,{len(groups['alu_table'])}",
           f".set DIV_COUNT,{len(DIV)}", f".set MAC_COUNT,{len(MAC)}"]
    for name, rows in groups.items():
        out.extend((".align 2", name + ":"))
        out.extend("    .long " + ",".join(f"0x{v & W32:08x}" for v in row) for row in rows)
    return "\n".join(out) + "\n"


def memory_words(input_word):
    first = input_word.to_bytes(4, "little")
    second = SECOND_WORD.to_bytes(4, "little")
    final = bytes((first[0], 0x2a, 0xc3, 0x91)) + second
    return (
        *(signed(b, 8) & W32 for b in first), 4,
        signed(int.from_bytes(first[:2], "little"), 16) & W32,
        signed(int.from_bytes(first[2:], "little"), 16) & W32, 4,
        signed(first[0], 8) & W32,
        signed(int.from_bytes(first[:2], "little"), 16) & W32,
        input_word,
        int.from_bytes(final[:4], "little"),
        signed(int.from_bytes(final[2:4], "little"), 16) & W32,
        signed(second[1], 8) & W32,
        SECOND_WORD,
    ), final


def plan(symbols):
    groups = {}
    groups["integer"] = [(f"{i:02d}/{k}", v)
                         for i, row in enumerate(alu_vectors())
                         for k, v in zip(ALU_FIELDS, alu_words(*row), strict=True)]
    div = []
    for i, (hi, lo, divisor) in enumerate(DIV):
        require(0 <= hi < divisor <= W32, "a fixture division must fit")
        quotient, remainder = divmod(hi * (1 << 32) + lo, divisor)
        div.extend([(f"{i:02d}/quotient", quotient), (f"{i:02d}/remainder", remainder),
                    (f"{i:02d}/remainder_high", 0)])
    groups["division"] = div
    mac = []
    for i, (mode, initial, a, b) in enumerate(MAC):
        total = initial + a * b
        if mode:
            total = min(max(total, -(1 << 47)), (1 << 47) - 1) & W48
        low, high = split(total)
        mac.extend([(f"{i:02d}/low", low), (f"{i:02d}/high", high),
                    (f"{i:02d}/Rm_delta", 4), (f"{i:02d}/Rn_delta", 8)])
    for medium, (a, b) in zip(("flash", "sdram"), MAC_PAIRS, strict=True):
        low, high = split(a * b)
        for name, value in (
            ("alias/low", low), ("alias/high", high), ("alias/Rm_and_Rn_delta", 8),
            ("distinct/low", low), ("distinct/high", high), ("distinct/Rm_delta", 4),
            ("distinct/Rn_delta", 8),
        ):
            mac.append((medium + "/" + name, value))
    groups["mac"] = mac
    memory, _ = memory_words(SCRATCH_WORD)
    groups["memory"] = list(zip(
        ("b0", "b1", "b2", "b3", "byte_post_delta", "w0", "w1", "word_post_delta",
         "alias_byte", "alias_word", "alias_long", "gbr_word_after_stores",
         "gbr_half_after_stores", "gbr_byte_from_later_word", "gbr_later_word"),
        memory, strict=True))
    groups["control"] = [
        ("bt_s_taken_path", 0), ("bt_s_taken_slot_T", 0),
        ("bt_s_untaken_path", 19), ("bt_s_untaken_slot_T", 1),
        ("bf_s_taken_path", 0), ("bf_s_taken_slot_T", 1),
        ("bf_s_untaken_path", 21), ("bf_s_untaken_slot_T", 0),
        ("bt_taken", 0), ("bt_taken_T", 1), ("bt_untaken", 23), ("bt_untaken_T", 0),
        ("bra_slot", 11), ("bsr_and_rts_slots", 15), ("bsr_pr", symbols["fixture_bsr_site"] + 4),
        ("jsr_and_rts_slots", 41), ("jsr_pr", symbols["fixture_jsr_site"] + 4),
        ("jsr_register_was_changed_in_slot", symbols["fixture_other"]),
    ]
    return groups


def mismatch(groups, words):
    wanted = [(kind, k, value) for kind, rows in groups.items() for k, value in rows]
    require(len(wanted) == len(words), "not every result word was produced")
    return [
        {"family": family, "word": label, "expected_u32": expected, "observed_u32": seen}
        for (family, label, expected), seen in zip(wanted, words, strict=True)
        if expected != seen
    ]


def repeated_first_word_pattern(groups):
    """Pin the narrow observed QEMU pattern; never substitute an oracle value.

    This separate expectation does not come from the documented numerical
    oracle. It is the hypothesis falsified or confirmed by each fresh run.
    """
    expected = dict(groups["mac"])
    out = []
    for medium, (first, _) in zip(("flash", "sdram"), MAC_PAIRS, strict=True):
        for half, value in zip(("low", "high"), split(first * first), strict=True):
            label = f"{medium}/alias/{half}"
            if expected[label] != value:
                out.append(dict(family="mac", word=label, expected_u32=expected[label],
                                observed_u32=value))
    return out


def executable(root, name):
    binary = root / "usr" / "bin" / name
    require(binary.is_file(), f"missing tool {name}")
    with binary.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    require(digest == PINS[name], f"incorrect tool bytes for {name}")
    return binary


def check_cmd(argv, env, cwd=None):
    p = subprocess.run([str(x) for x in argv], cwd=cwd, env=env, timeout=30, check=False,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    require(p.returncode == 0,
            f"{Path(argv[0]).name} error {p.returncode}: {p.stderr.decode(errors='replace')[:600]}")
    return p.stdout


def compile_fixture(tools, env, tmp, scratch_word, branch_mutation):
    (tmp / "vectors.inc").write_text(literal_table(), encoding="ascii")
    check_cmd([
        tools["sh4-linux-gnu-as"], "-little", "--isa=sh4",
        "--defsym", f"SCRATCH_WORD={scratch_word}", "--defsym", f"BRANCH_CONTROL={branch_mutation}",
        SOURCE, "-o", "fixture.o",
    ], env, tmp)
    check_cmd([tools["sh4-linux-gnu-ld"], "-EL", "-Ttext=0xa0000000", "--entry=_start",
               "fixture.o", "-o", "fixture.elf"], env, tmp)
    syms = {}
    rawsyms = check_cmd([tools["sh4-linux-gnu-nm"], "--defined-only", "fixture.elf"], env, tmp)
    need = {"_start", "fixture_hold", "fixture_bsr_site", "fixture_jsr_site", "fixture_other"}
    for line in rawsyms.decode("ascii").splitlines():
        address, _, name = line.split()
        if name in need:
            require(name not in syms, "duplicate linked observation symbol")
            syms[name] = int(address, 16)
    require(set(syms) == need and syms["_start"] == RESET, "unexpected linker symbols")
    check_cmd([tools["sh4-linux-gnu-objcopy"], "-O", "binary", "-j", ".text",
               "fixture.elf", "fixture.bin"], env, tmp)
    code = (tmp / "fixture.bin").read_bytes()
    require(256 < len(code) < 65536 and all(RESET <= a < RESET + len(code) for a in syms.values()),
            "oversize/reset mismatch")
    flash = tmp / "reset-fixture.flash"
    flash.write_bytes(code.ljust(FLASH_BYTES, b"\xff"))
    return flash, code, syms


class Monitor:
    """Tiny QMP reader; only standard read-only observation plus start/stop."""
    def __init__(self, p):
        self.p = p
        self.buf = b""
        self.serial = 0
        greeting = self.receive()
        require(isinstance(greeting.get("QMP"), dict), "missing QMP greeting")
        self.do("qmp_capabilities")

    def receive(self, timeout=8):
        deadline = time.monotonic() + timeout
        while b"\n" not in self.buf:
            remain = deadline - time.monotonic()
            if remain <= 0 or not select.select([self.p.stdout], [], [], remain)[0]:
                raise ValueError("local QMP timed out before observation")
            chunk = os.read(self.p.stdout.fileno(), 65536)
            require(bool(chunk) and len(self.buf) + len(chunk) < 1 << 20, "invalid QMP local response")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        item = json.loads(line)
        require(isinstance(item, dict), "not a QMP object")
        return item

    def do(self, cmd, **args):
        self.serial += 1
        flight = self.serial
        msg = {"execute": cmd, "arguments": args, "id": flight}
        self.p.stdin.write((json.dumps(msg) + "\n").encode("ascii"))
        self.p.stdin.flush()
        for _ in range(12):
            item = self.receive()
            if item.get("id") == flight:
                require("return" in item, f"QMP {cmd} did not complete")
                return item["return"]
            require("event" in item, "unexpected QMP response ID")
        raise ValueError(f"missing QMP response {cmd}")

    def pc(self):
        s = self.do("human-monitor-command", **{"command-line": "info registers"})
        m = re.search(r"\bpc=0x([a-f0-9]+)\b", s, re.I)
        require(m is not None, "R2D PC unavailable")
        return int(m[1], 16)

    def dump(self, address, length, path):
        self.do("pmemsave", val=address, size=length, filename=str(path))
        raw = path.read_bytes()
        require(len(raw) == length, "truncated observed physical address range")
        return raw


def capture(tools, env, data, tmp, flash, symbols, nwords, single_insn=False):
    buffer = tmp / "buffer.readonly"
    cmd = [
        tools["qemu-system-sh4"], "-L", data, "-M", "r2d", "-S", "-nodefaults",
        "-nic", "none", "-display", "none", "-serial", "none", "-monitor", "none",
        "-qmp", "stdio", "-drive", f"if=pflash,index=0,format=raw,readonly=on,file={flash}",
    ]
    if single_insn:
        cmd.extend(("-accel", "tcg,one-insn-per-tb=on"))
    extent = 16 + 4 * nwords
    with (tmp / "qemu.stderr").open("wb") as err:
        p = subprocess.Popen([str(x) for x in cmd], cwd=tmp, env=env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=err)
        try:
            m = Monitor(p)
            require(m.pc() == RESET and m.do("query-status")["running"] is False,
                    "not a paused R2D reset")
            before = m.dump(MAIL - GUARD, extent + 2 * GUARD, buffer)
            s0 = m.dump(SCRATCH, 32, buffer)
            a0 = m.dump(MAC_RAM, 16, buffer)
            require(before == bytes(len(before)) and s0 == bytes(32) and a0 == bytes(16),
                    "an observation was already present before guest execution")
            m.do("cont")
            for _ in range(150):
                hdr = m.dump(MAIL, 16, buffer)
                if int.from_bytes(hdr[:4], "little") == DONE:
                    break
                time.sleep(0.01)
            else:
                raise ValueError("fixture did not write its completion marker")
            m.do("stop")
            done_pc = m.pc()
            require(done_pc in (symbols["fixture_hold"], symbols["fixture_hold"] + 2),
                    "completed guest was not in its authored hold loop")
            after = m.dump(MAIL - GUARD, extent + 2 * GUARD, buffer)
            scratch = m.dump(SCRATCH, 32, buffer)
            require(m.dump(MAC_RAM, 16, buffer) == struct.pack("<2i", *MAC_PAIRS[1]) + bytes(8),
                    "guest RAM operands or their guards differed")
            require(after[:GUARD] == after[-GUARD:] == bytes(GUARD),
                    "fixture wrote outside the observation extent")
            require(struct.unpack("<4I", after[GUARD:GUARD + 16]) == (DONE, 4 * nwords, VERSION, 0),
                    "guest-reported output dimensions do not match")
            m.do("quit")
            require(p.wait(timeout=5) == 0, "ordinary emulator quit did not complete")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)
            p.stdin.close()
            p.stdout.close()
    require((tmp / "qemu.stderr").read_bytes() == b"", "unexpected stderr in the standalone emulator")
    payload = after[GUARD + 16:-GUARD]
    return payload, scratch, {
        "initial_pc": f"0x{RESET:08x}", "final_in_authored_hold_loop": True,
        "initial_ordinary_ram_unmodified": True, "guards_untouched": True,
        "observed_payload_sha256": sha(payload), "observed_scratch_sha256": sha(scratch),
    }


def run(toolchain_root):
    root = toolchain_root.resolve()
    tools = {name: executable(root, name) for name in PINS}
    data = root / "usr" / "share" / "qemu"
    lib = root / "usr" / "lib" / "x86_64-linux-gnu"
    require(data.is_dir() and lib.is_dir(), "extracted pinned QEMU data/libraries required")
    env = dict(os.environ, LD_LIBRARY_PATH=str(lib), LC_ALL="C", TZ="UTC")
    qver = check_cmd([tools["qemu-system-sh4"], "--version"], env).decode().splitlines()[0]
    gver = check_cmd([tools["sh4-linux-gnu-as"], "--version"], env).decode().splitlines()[0]
    require("10.0.13" in qver and gver.endswith("2.44"), "tool versions not pinned")
    cases, single_instruction_observation = {}, None
    for case, word, branch in (("original", SCRATCH_WORD, 0),
                               ("different_byte_lane", SCRATCH_WORD ^ 0x80, 0),
                               ("different_branch_T", SCRATCH_WORD, 1)):
        with tempfile.TemporaryDirectory(prefix="sh4-011-") as name:
            tmp = Path(name)
            flash, code, symbols = compile_fixture(tools, env, tmp, word, branch)
            before = sha(flash.read_bytes())
            groups = plan(symbols)
            expected = tuple(v for rows in groups.values() for _, v in rows)
            nwords = len(expected)
            payload, scratch, obs = capture(tools, env, data, tmp, flash, symbols, nwords)
            if case == "original":
                single_payload, single_scratch, single_instruction_observation = capture(
                    tools, env, data, tmp, flash, symbols, nwords, single_insn=True)
                require((single_payload, single_scratch) == (payload, scratch),
                        "alternate TCG translation granularity changed ordinary readback")
            require(sha(flash.read_bytes()) == before, "readonly reset image bytes changed")
        words = struct.unpack(f"<{nwords}I", payload)
        diffs = mismatch(groups, words)
        expected_scratch = memory_words(SCRATCH_WORD)[1] + bytes(24)
        require(scratch == memory_words(word)[1] + bytes(24), "physical endian/GBR observation differs")
        algebra = [d for d in diffs if d["family"] == "mac"]
        require(algebra == repeated_first_word_pattern(groups),
                "pinned MAC.L observation changed: " + json.dumps(algebra))
        distinct = [d for d in diffs if d["family"] != "mac"]
        if case == "original":
            require(not distinct, "new independent Renesas oracle mismatch: " + json.dumps(distinct[:10]))
        elif case == "different_byte_lane":
            require({(d["family"], d["word"]) for d in distinct} == {
                ("memory", f) for f in
                ("b0", "w0", "alias_byte", "alias_word", "alias_long", "gbr_word_after_stores")
            } and scratch != expected_scratch, "known byte-lane negative did not differ as expected")
        else:
            require(distinct == [{"family": "control", "word": "bt_s_taken_path",
                                  "expected_u32": 0, "observed_u32": 19}]
                    and scratch == expected_scratch, "ordinary branch-selection negative did not differ as expected")
        obs.update({
            "generated_program_sha256": sha(code), "generated_program_bytes": len(code),
            "program_flash_sha256": before, "program_flash_unchanged": True,
            "observed_payload_bytes": len(payload),
            "documented_mac_alias_differences": algebra,
            "deliberate_negative_word_differences": distinct,
            "matches_documented_oracle_completely": not diffs,
        })
        cases[case] = obs
    return {
        "schema": "omega011-generic-sh4-numerical-conformance-v1", "base_commit": BASE,
        "release": "BLOCKER 001 / NO_GO", "acceptance_gates_promoted": [],
        "scope": "standalone authored reset program on pristine R2D",
        "oem_bytes_used": False, "exception_paths_tested": False, "live_ce_or_filesys": False,
        "tools": {"qemu_version": qver, "assembler_version": gver, "executable_sha256": PINS},
        "source": {"assembly_sha256": sha(SOURCE.read_bytes()),
                   "authored_vector_source_sha256": sha(literal_table().encode("ascii"))},
        "families": {k: len(rows) for k, rows in groups.items()},
        "alu_vectors": len(alu_vectors()), "division_vectors": len(DIV),
        "mac_vectors_including_alias_and_distinct": len(MAC) + 2 * len(MAC_PAIRS),
        "original_compared_result_words": nwords,
        "original_documented_matches": nwords - len(cases["original"]["documented_mac_alias_differences"]),
        "complete_conformance_observed": False,
        "finished_reset_sessions": len(cases) + 1, "cases": cases,
        "alternate_tcg": {
            "mode": "one-insn-per-tb=on",
            "original_readback_byte_identical": True,
            "observation": single_instruction_observation,
        },
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--toolchain-root", type=Path, required=True,
                   help="private extraction of the pinned Debian packets")
    p.add_argument("--require-full-match", action="store_true",
                   help="return 3 on documented arithmetic divergence, without suppressing its receipt")
    a = p.parse_args()
    try:
        result = run(a.toolchain_root)
        print(json.dumps(result, sort_keys=True, indent=2))
        if a.require_full_match and not result["complete_conformance_observed"]:
            p.exit(3, "standalone evidence records a real arithmetic divergence\n")
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        p.exit(2, f"standalone conformance not confirmed: {e}\n")


if __name__ == "__main__":
    main()
