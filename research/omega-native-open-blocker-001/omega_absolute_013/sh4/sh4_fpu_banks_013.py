#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Authored FPU register-bank isolation, exact vector math and finite FP widths."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
from fractions import Fraction
import json
import os
from pathlib import Path
import subprocess
import tempfile

import sh4_fpu_013 as component
from sh4_fpu_013 import require, sha

SELF=Path(__file__).resolve()
SOURCE=SELF.with_suffix(".S")


@dataclass(frozen=True)
class BankVector:
    matrix: tuple[tuple[int, ...], ...]=((3,-2,5,1),(-1,6,2,7),(4,-3,1,0),(2,1,4,-2))
    vector: tuple[int,...]=(2,-3,1,4)
    dot: tuple[int,...]=(-1,2,3,1)
    visible_sentinels: tuple[int,int]=(-29,103)
    # 1+3*2^-24: exactly halfway between binary32's second and third values above 1.
    narrow_from: int=0x3ff0000030000000
    widen_from: int=0xbf800003
    signed: int=-33554431


REFERENCE=BankVector()


def changed_fixture():
    changed=(*REFERENCE.matrix[:3],(*REFERENCE.matrix[3][:3],-3))
    return replace(REFERENCE,matrix=changed)


def exact64(bits):
    e=(bits>>52)&0x7ff
    require(0<=bits<1<<64 and 0<e<2047,"double oracle accepts only finite normal values")
    x=((1<<52)|(bits&((1<<52)-1)))*component.pow2(e-1075)
    return -x if bits>>63 else x


def exact_encode64(value):
    """Defensive exact encoder: widening normals or int32 must not round."""
    value=Fraction(value)
    if value==0:
        return 0
    sign=(1<<63) if value<0 else 0
    value=abs(value)
    e=value.numerator.bit_length()-value.denominator.bit_length()
    if value<component.pow2(e):
        e-=1
    mantissa=value*component.pow2(52-e)
    require(mantissa.denominator==1 and (1<<52)<=mantissa<(1<<53) and -1022<=e<=1023,
            "widening generated an inexact/out-of-range result")
    return sign|((e+1023)<<52)|(int(mantissa)-(1<<52))


def halves(value):
    return value>>32, value&component.M32


def literal(v):
    columns=[v.matrix[row][column] for column in range(4) for row in range(4)]
    words=[component.encode(x,"RN") for x in (*columns,*v.visible_sentinels,*v.vector,*v.dot)]
    words.extend((*halves(v.narrow_from), v.widen_from, v.signed & component.M32))
    return "fixture_table:\n"+"".join(f"    .long 0x{w:08x}\n" for w in words)


def oracle(v):
    require(all(abs(x)<=128 for row in v.matrix for x in row) and all(abs(x)<=128 for x in (*v.vector,*v.dot)),
            "vector control limited to exactly computed small integers")
    coordinates=tuple(sum(a*b for a,b in zip(row,v.vector,strict=True)) for row in v.matrix)
    dot=sum(a*b for a,b in zip(coordinates,v.dot,strict=True))
    narrow=exact64(v.narrow_from)
    require(-(1<<31)<=int(narrow)<1<<31 and -(1<<31)<=v.signed<1<<31,"conversion out of signed range")
    wide_high,wide_low=halves(exact_encode64(component.exact(v.widen_from)))
    int_high,int_low=halves(exact_encode64(v.signed))
    out={}
    for mode in component.MODES:
        for i,x in enumerate(coordinates):
            out[f"{mode}/FTRV/out{i}"]=component.encode(x,mode)
        for name,w in (("FIPR/dot",component.encode(dot,mode)),
                       ("opposite-bank/fr0",component.encode(v.matrix[0][0],mode)),
                       ("opposite-bank/fr15",component.encode(v.matrix[3][3],mode)),
                       ("visible-bank/fr0",component.encode(v.visible_sentinels[0],mode)),
                       ("visible-bank/fr15",component.encode(v.visible_sentinels[1],mode)),
                       ("FCNVDS/binary32",component.encode(narrow,mode)),
                       ("FTRC/from-binary64",int(narrow)&component.M32),
                       ("FCNVSD/high-fr6",wide_high),("FCNVSD/low-fr7",wide_low),
                       ("FLOAT/high-fr0",int_high),("FLOAT/low-fr1",int_low)):
            out[f"{mode}/{name}"]=w
    return out


def run(root, comparison_root=None):
    prev=component.previous()
    monitor=prev.load_monitor()
    root=root.resolve()
    tools={n:monitor.executable(root,n) for n in monitor.PINS}
    lib,data=root/"usr/lib/x86_64-linux-gnu",root/"usr/share/qemu"
    require(lib.is_dir() and data.is_dir(), "pinned toolchain extraction incomplete")
    env=dict(os.environ,LD_LIBRARY_PATH=str(lib),LC_ALL="C",TZ="UTC")
    qemu=tools["qemu-system-sh4"]
    version=monitor.check_cmd([qemu,"--version"],env).decode().splitlines()[0]
    require("10.0.13" in version,"unexpected pinned baseline QEMU")
    profiles=[("qemu-10.0.13",qemu,data,env,version,monitor.PINS["qemu-system-sh4"],component.RESET)]
    if comparison_root is not None:
        alt=prev.comparison_tools(comparison_root,lib,env,monitor)
        profiles.append(("qemu-11.1.4",*alt,0))
    runs,controls={},{}
    vectors=(("reference",REFERENCE),("changed-matrix-coefficient",changed_fixture()))
    for label,binary,qdata,env,version,pin,pc in profiles:
        for variant,v in vectors:
            expected=oracle(v)
            with tempfile.TemporaryDirectory(prefix="omega013-fpu-bank-") as loc:
                folder=Path(loc)
                flash,hold,artifacts=component.setup(monitor,tools,env,folder,v,source=SOURCE,render=literal)
                raw,obs=component.capture(monitor,binary,qdata,env,folder,flash,hold,None,pc,words=len(expected))
                require(obs["cpu"]=="sh7751r" and sha(flash.read_bytes())==artifacts["pflash_sha256"],
                        "authored flash changed or CPU differs")
                result,comparison=component.compare(raw,expected)
                runs[f"{label}/{variant}"]=dict(obs,**comparison,fixture=artifacts,qemu_version=version,
                          qemu_executable_sha256=pin,readonly_flash_unchanged=True)
                if variant=="reference":
                    expected_reference=expected
                    observed_reference=result
                    if label==profiles[0][0]:
                        witnesses={k:f"0x{x:08x}" for k,x in result.items()}
                else:
                    expected_delta=component.changed_words(expected_reference,expected)
                    actual_delta=component.changed_words(observed_reference,result)
                    require(expected_delta,"unchanged negative matrix oracle")
                    controls[label]={"expected_changed_keys":expected_delta,"observed_changed_keys":actual_delta,
                                     "exact_key_delta_match":expected_delta==actual_delta,
                                     "rejected_stale_oracle":bool(component.compare(raw,expected_reference)[1]["mismatch_count"])}
    return {"schema":"omega013-sh4-fpu-banks-v1","base_commit":component.BASE,"evidence_level":"architecture-only",
            "scope":"authored exact vector controls, two FPU banks, finite single/double conversion",
            "release":"BLOCKER 001 / NO_GO", "gates_promoted":[],"live_ce_run":False,"boot_or_oem_credit":False,
            "system_exceptions_tested":False,"reference_words_per_run":len(oracle(REFERENCE)),"runs":runs,
            "controls":controls,"public_witnesses":witnesses,"fresh_emulator_runs":len(runs),
            "all_documented_words_matched":all(not o["mismatch_count"] for o in runs.values()),
            "all_negative_controls_detected":all(o["exact_key_delta_match"] and o["rejected_stale_oracle"] for o in controls.values()),
            "sources":{"fixture_assembly_sha256":sha(SOURCE.read_bytes()),"python_runner_sha256":sha(SELF.read_bytes()),
                       "pinned_012_tools_wrapper_sha256":component.PREV_SHA,
                       "pinned_011_readonly_monitor_sha256":prev.PREVIOUS_SHA,
                       "shared_013_numeric_runner_sha256":sha(component.SELF.read_bytes())},
            "primary_document":"Renesas REJ09B0318-0600 §§6.6, 9.28, 9.29, 9.31, 9.35, 9.41, 9.46, 9.47"}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--toolchain-root",required=True,type=Path)
    p.add_argument("--comparison-root",type=Path)
    p.add_argument("--require-full-match",action="store_true")
    args=p.parse_args()
    try:
        receipt=run(args.toolchain_root,args.comparison_root)
        print(json.dumps(receipt,sort_keys=True,indent=2))
        if args.require_full_match and not (receipt["all_documented_words_matched"] and receipt["all_negative_controls_detected"]):
            p.exit(3,"documented numerical-bank scope differs\n")
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as exc:
        p.exit(2,f"authored SH-4 numeric bank experiment not confirmed: {exc}\n")


if __name__=="__main__":
    main()
