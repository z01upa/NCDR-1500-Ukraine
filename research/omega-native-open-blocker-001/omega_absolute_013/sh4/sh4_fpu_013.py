#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run a generated, finite numerical SH-4 fixture on SHA-pinned stock QEMU.

No OEM input is accepted. The host never supplies register or RAM state to the
running guest. An exact-rational oracle does not use host floating point.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
from fractions import Fraction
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

BASE = "ba7a065e29b121d5e3042fecd96a658ebe558119"
SELF = Path(__file__).resolve()
SOURCE = SELF.with_suffix(".S")
PREV = SELF.parents[2] / "omega_absolute_012" / "sh4" / "sh4_macw_012.py"
PREV_SHA = "cf7c447f8ae6d9bd84f5bbf326bcbaddc5615d7a2c0b99895bc7eda76a255b78"
M32, RESET, MAIL = 0xffffffff, 0xa0000000, 0x0c00c000
DONE, FORMAT, FLASH_BYTES, GUARD = 0x33555046, 0x00030000, 16 << 20, 16
FIELDS = ("fmac", "fmul", "fmul-fadd", "float", "ftrc")
MODES = ("RN", "RZ")


@dataclass(frozen=True)
class Case:
    name: str
    a: int
    b: int
    c: int
    integer: int


CASES = (
    Case("positive-fused-cancellation", 0x3f800001, 0x3f7ffffe, 0xbf800000, 16777217),
    Case("negative-fused-cancellation", 0xbf800001, 0x3f7ffffe, 0x3f800000, -16777217),
    Case("tie-even-below-positive", 0x3f800000, 0x33800000, 0x3f800000, 16777217),
    Case("tie-odd-below-positive", 0x3f800000, 0x33800000, 0x3f800001, 16777219),
    Case("tie-even-below-negative", 0xbf800000, 0x33800000, 0xbf800000, -16777217),
    Case("tie-odd-below-negative", 0xbf800000, 0x33800000, 0xbf800001, -16777219),
    Case("tie-normal-binary-exponent", 0x3f800000, 0x33800000, 0x3fffffff, 33554431),
    Case("mixed-sign-exact", 0xbf400000, 0x3f000000, 0x3fc00000, 103),
    Case("ftrc-positive-inexact", 0x3f000000, 0x3f800000, 0x3fe00000, 0),
    Case("ftrc-negative-inexact", 0xbf000000, 0x3f800000, 0xbfe00000, -1),
    Case("ftrc-positive-below-one", 0x3fc00000, 0x3f400000, 0x3f7fffff, 1),
    Case("ftrc-negative-below-one", 0xbfc00000, 0x3f400000, 0xbf7fffff, -103),
    Case("ftrc-positive-high", 0x3f800000, 0x3f800000, 0x4effffff, 2147483519),
    Case("ftrc-negative-high", 0xbf800000, 0x3f800000, 0xceffffff, -2147483519),
    Case("ftrc-signed-minimum", 0x3f800000, 0x3f800000, 0xcf000000, -2147483648),
    Case("rounded-int-bit-carry", 0x40800000, 0x3e800000, 0x40400000, -33554431),
    Case("shifted-fused-cancellation", 0x43800001, 0x3b7ffffe, 0xbf800000, 134217733),
    Case("partial-product-residual", 0x3f80f001, 0x3f7003ff, 0xbf800005, -134217733),
    Case("exact-noninteger-addend", 0x3fc00000, 0x3fc00000, 0x40200000, 4095),
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def previous():
    require(sha(PREV.read_bytes()) == PREV_SHA, "pinned 012 toolchain wrapper changed")
    name = "_omega012_sh4_tools_for_013"
    spec=importlib.util.spec_from_file_location(name, PREV)
    module=importlib.util.module_from_spec(spec)
    sys.modules[name]=module
    spec.loader.exec_module(module)
    return module


def pow2(power):
    return Fraction(1 << power) if power >= 0 else Fraction(1, 1 << -power)


def exact(bits):
    """Decode only positive zero and finite, normal binary32 operands."""
    if bits == 0:
        return Fraction(0)
    require(0 <= bits <= M32, "out of binary32 format")
    e = (bits >> 23) & 0xff
    require(0 < e < 255, "oracle excludes denormals, negative zero and nonfinite values")
    magnitude = ((1 << 23) | (bits & ((1 << 23)-1))) * pow2(e-150)
    return -magnitude if bits >> 31 else magnitude


def encode(value, mode):
    """Round rational normal/zero to IEEE binary32, RN-half-even or RZ."""
    require(mode in MODES, "unsupported numerical rounding mode")
    value = Fraction(value)
    if value == 0:
        return 0
    sign = (1 << 31) if value < 0 else 0
    value = abs(value)
    e = value.numerator.bit_length() - value.denominator.bit_length()
    if value < pow2(e):
        e -= 1
    require(-126 <= e <= 127, "oracle normal range exceeded")
    scaled = value * pow2(23-e)
    significand, tail = divmod(scaled.numerator, scaled.denominator)
    if mode == "RN" and (2*tail > scaled.denominator or
                          (2*tail == scaled.denominator and significand & 1)):
        significand += 1
    if significand == (1 << 24):
        e += 1
        significand >>= 1
    require(e <= 127 and (1 << 23) <= significand < (1 << 24), "rounded normal range exceeded")
    return sign | ((e+127)<<23) | (significand-(1<<23))


def oracle(cases):
    out = {}
    require(len({case.name for case in cases}) == len(cases), "ambiguous case labels")
    for mode in MODES:
        for case in cases:
            a, b, c = map(exact, (case.a,case.b,case.c))
            require(-(1<<31) <= int(c) < (1<<31) and -(1<<31) <= case.integer < (1<<31),
                    "conversion outside signed-32 range")
            mul = encode(a*b, mode)
            words = (encode(a*b+c, mode), mul, encode(exact(mul)+c, mode),
                     encode(case.integer, mode), int(c) & M32)
            for f, word in zip(FIELDS, words, strict=True):
                out[f"{mode}/{case.name}/{f}"] = word
    return out


def literal(cases):
    if not 0 < len(cases) <= 64:
        raise ValueError("fixture case count outside designed limits")
    lines = [f".set VECTOR_COUNT,{len(cases)}", "fixture_table:"]
    for row in cases:
        lines.append("    .long " + ",".join(f"0x{word & M32:08x}"
                     for word in (row.a,row.b,row.c,row.integer)))
    return "\n".join(lines)+"\n"


def changed_cases():
    """One independent addend bit changes; instructions and row count do not."""
    return (replace(CASES[0], c=CASES[0].c ^ 1),) + CASES[1:]


def setup(r, tools, env, folder, cases, *, source=SOURCE, render=literal):
    text=render(cases)
    (folder/"vectors.inc").write_text(text, encoding="ascii")
    r.check_cmd([tools["sh4-linux-gnu-as"],"-little","--isa=sh4",source,"-o","fixture.o"],env,folder)
    r.check_cmd([tools["sh4-linux-gnu-ld"],"-EL","-Ttext=0xa0000000","--entry=_start",
                 "fixture.o","-o","fixture.elf"],env,folder)
    symbols=r.check_cmd([tools["sh4-linux-gnu-nm"],"--defined-only","fixture.elf"],env,folder)
    syms={name:int(addr,16) for addr,_,name in map(str.split,symbols.decode("ascii").splitlines())}
    r.check_cmd([tools["sh4-linux-gnu-objcopy"],"-O","binary","-j",".text","fixture.elf","fixture.bin"],env,folder)
    code=(folder/"fixture.bin").read_bytes()
    require(syms.get("_start")==RESET and 256<len(code)<4096 and RESET<=syms["fixture_hold"]<RESET+len(code),
            "unexpected authored fixture linkage")
    flash=folder/"fixture.flash"
    block=code.ljust(FLASH_BYTES,b"\xff")
    flash.write_bytes(block)
    return flash, syms["fixture_hold"], {
        "linked_program_bytes":len(code), "linked_program_sha256":sha(code),
        "pflash_size":len(block), "pflash_sha256":sha(block), "input_table_sha256":sha(text.encode("ascii"))}


def capture(r, qemu, data, env, folder, flash, hold, cases, initial_pc, extra=(), *, words=None):
    size=4*(len(cases)*len(MODES)*len(FIELDS) if words is None else words)
    saved=folder/"ordinary-sdram.bin"
    command=[qemu,"-L",data,"-M","r2d","-S","-nodefaults","-nic","none","-display","none",
             "-serial","none","-monitor","none","-qmp","stdio","-drive",
             f"if=pflash,index=0,format=raw,readonly=on,file={flash}", *extra]
    errfile=folder/"qemu.stderr"
    readsize=16+size+2*GUARD
    with errfile.open("wb") as err:
        p=subprocess.Popen([str(v) for v in command], cwd=folder, env=env,
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        try:
            m=r.Monitor(p)
            pc=m.pc()
            require(pc==initial_pc and not m.do("query-status")["running"], "unexpected paused board reset")
            require(m.dump(0,64,saved)==flash.read_bytes()[:64], "authored PFlash not mapped")
            require(m.dump(MAIL-GUARD,readsize,saved)==bytes(readsize), "SDRAM observation not initially zero")
            model=re.findall(r"\b(sh775[01]r)-superh-cpu\b",
                             m.do("human-monitor-command", **{"command-line":"info qom-tree"}))
            require(len(model)==1, "R2D CPU not unambiguously observed")
            m.do("cont")
            for _ in range(200):
                if m.dump(MAIL,4,saved)==struct.pack("<I",DONE):
                    break
                time.sleep(0.02)
            else:
                raise ValueError("authored arithmetic did not reach completion")
            m.do("stop")
            halt=(initial_pc+hold-RESET)&M32
            require(m.pc() in (halt,halt+2), "guest did not stop in authored hold loop")
            out=m.dump(MAIL-GUARD,readsize,saved)
            require(out[:GUARD]==out[-GUARD:]==bytes(GUARD), "SDRAM guard bands changed")
            require(struct.unpack("<4I", out[GUARD:GUARD+16])==(DONE,size,FORMAT,0),
                    "guest report dimensions did not match")
            m.do("quit")
            require(p.wait(timeout=5)==0,"QEMU did not complete quit")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)
            p.stdin.close()
            p.stdout.close()
    require(errfile.read_bytes()==b"", "unexpected emulator diagnostics")
    observed=out[GUARD+16:-GUARD]
    return observed,{"cpu":model[0], "initial_pc":f"0x{pc:08x}","hold_pc_alias":f"0x{halt:08x}",
                     "size":size,"sha256":sha(observed),"initial_sdram_zero":True,
                     "guard_bands_unchanged":True,"authored_pflash_verified":True}


def compare(raw, expected):
    require(len(raw)==4*len(expected),"invalid result extent")
    observed=dict(zip(expected,struct.unpack(f"<{len(expected)}I",raw),strict=True))
    differences=[{"key":k,"expected":f"0x{w:08x}","actual":f"0x{observed[k]:08x}"}
                 for k,w in expected.items() if observed[k]!=w]
    return observed,{"matching_words":len(expected)-len(differences),"mismatch_count":len(differences),
                     "mismatches":differences}


def witness_words(observed):
    targets={CASES[i].name for i in (0,1,2,3,6,8,9,12,14)}
    return {key:f"0x{word:08x}" for key,word in observed.items() if key.split("/")[1] in targets}


def changed_words(before, after):
    require(before.keys()==after.keys(),"change control output keys differ")
    return sorted(k for k in before if before[k]!=after[k])


def run(root, alt_root=None):
    previous_layer=previous()
    r=previous_layer.load_monitor()
    root=root.resolve()
    tools={n:r.executable(root,n) for n in r.PINS}
    lib,data=root/"usr/lib/x86_64-linux-gnu",root/"usr/share/qemu"
    require(lib.is_dir() and data.is_dir(), "pinned toolchain extraction incomplete")
    env=dict(os.environ,LD_LIBRARY_PATH=str(lib),LC_ALL="C",TZ="UTC")
    bq=tools["qemu-system-sh4"]
    bver=r.check_cmd([bq,"--version"],env).decode().splitlines()[0]
    asver=r.check_cmd([tools["sh4-linux-gnu-as"],"--version"],env).decode().splitlines()[0]
    require("10.0.13" in bver and asver.endswith("2.44"), "unexpected pinned baseline toolchain")
    alternatives=[("qemu-10.0.13-sh7750r",bq,data,env,RESET,("-cpu","sh7750r"),"sh7750r",bver,r.PINS["qemu-system-sh4"]),
                  ("qemu-10.0.13-single-insn-tcg",bq,data,env,RESET,("-accel","tcg,one-insn-per-tb=on"),"sh7751r",bver,r.PINS["qemu-system-sh4"])]
    if alt_root is not None:
        aq,adata,aenv,aver,apin=previous_layer.comparison_tools(alt_root,lib,env,r)
        alternatives.append(("qemu-11.1.4-default",aq,adata,aenv,0,(),"sh7751r",aver,apin))
    variants=[("qemu-10.0.13-default",bq,data,env,RESET,(),"sh7751r",bver,r.PINS["qemu-system-sh4"]),*alternatives]
    results={}
    coupled_mutation={}
    for key,qemu,qdata,qenv,pc,extra,cpu,version,pin in variants:
        for name,cases in (("reference",CASES),("changed-addend-lsb",changed_cases())):
            expected=oracle(cases)
            with tempfile.TemporaryDirectory(prefix="omega013-fpu-") as loc:
                folder=Path(loc)
                flash,hold,artifacts=setup(r,tools,env,folder,cases)
                raw,obs=capture(r,qemu,qdata,qenv,folder,flash,hold,cases,pc,extra)
                require(obs["cpu"]==cpu and sha(flash.read_bytes())==artifacts["pflash_sha256"],
                        "authored flash changed or CPU differs")
                observed,verdict=compare(raw,expected)
                results[f"{key}/{name}"]=dict(obs,**verdict,fixture=artifacts,
                       qemu_version=version,qemu_executable_sha256=pin,readonly_flash_unchanged=True)
                if name=="reference":
                    reference=(expected,observed)
                    if key==variants[0][0]:
                        witnesses=witness_words(observed)
                else:
                    differences=changed_words(reference[0],expected)
                    mutated=changed_words(reference[1],observed)
                    require(differences, "stale control did not distinguish changed authored addend")
                    coupled_mutation[key]={"observed_changed_keys":mutated,
                                           "expected_changed_keys":differences,
                                           "exact_key_delta_match":mutated==differences,
                                           "rejected_stale_oracle":bool(compare(raw,reference[0])[1]["mismatch_count"])}
    return {"schema":"omega013-sh4-fpu-conformance-v1","base_commit":BASE,
            "evidence_level":"architecture-only", "release":"BLOCKER 001 / NO_GO",
            "gates_promoted":[],"boot_or_oem_credit":False,"live_ce_run":False,"system_exceptions_tested":False,
            "scope":"finite authored binary32 arithmetic on public stock R2D emulation",
            "case_count":len(CASES)*len(MODES),"reference_words_per_run":len(CASES)*len(MODES)*len(FIELDS),
            "operations":list(FIELDS),"rounding_modes":list(MODES), "runs":results,
            "controls":coupled_mutation,"selected_public_witnesses":witnesses,
            "all_documented_words_matched":all(not o["mismatch_count"] for o in results.values()),
            "all_negative_controls_detected":all(o["exact_key_delta_match"] and o["rejected_stale_oracle"]
                                                    for o in coupled_mutation.values()),
            "fresh_emulator_runs":len(results),"sources":{
                "fixture_assembly_sha256":sha(SOURCE.read_bytes()),"python_runner_sha256":sha(SELF.read_bytes()),
                "pinned_012_tools_wrapper_sha256":PREV_SHA,"pinned_011_readonly_monitor_sha256":previous_layer.PREVIOUS_SHA},
            "toolchain":{"assembler":asver,"base_executable_sha256":r.PINS},
            "primary_document":"Renesas REJ09B0318-0600 §§6.3, 9.26, 9.35, 9.36, 9.39, 9.46"}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--toolchain-root",type=Path,required=True)
    p.add_argument("--comparison-root",type=Path)
    p.add_argument("--require-full-match",action="store_true", help="emit receipt and return 3 if the documented scope fails")
    args=p.parse_args()
    try:
        receipt=run(args.toolchain_root,args.comparison_root)
        print(json.dumps(receipt,sort_keys=True,indent=2))
        if args.require_full_match and not(receipt["all_documented_words_matched"] and receipt["all_negative_controls_detected"]):
            p.exit(3,"documented arithmetic or changed-input control differed\n")
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as exc:
        p.exit(2,f"authored SH-4 experiment not confirmed: {exc}\n")


if __name__=="__main__":
    main()
