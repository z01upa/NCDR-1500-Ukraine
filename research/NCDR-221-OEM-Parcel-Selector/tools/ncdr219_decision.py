#!/usr/bin/env python3
"""Fail-closed readiness gates and targeted external reference table."""
import argparse
import csv
import json
from pathlib import Path
import shutil
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0
from tools.first_street_gate import digest,EUZ
from tools.ncdr219_s4 import write

def decision(s4,s6,external,mapping):
    ready=(s4.get("live_complete") is True and s4.get("slot_safe") is True and
           s6.get("opaque_domains_resolved") is True and external.get("all_external_closed") is True
           and mapping.get("new_s4_encoding_verified") is True)
    return "YES" if ready else "NO"

def assert_verified(asserted,s4,s6,external,mapping):
    if asserted and decision(s4,s6,external,mapping)!="YES":
        raise ValueError("VERIFIED does not follow from bounded evidence")

def table(source,out,previous):
    prefix="EUZ.MP0"
    s6=json.loads((out/"S6_DEPENDENCIES.json").read_text())
    ext=json.loads((out/"RT_FEA_DEPENDENCIES.json").read_text())
    remote=json.loads((previous/"S0_REFERENCE_CLOSURE.json").read_text())["remote_independent_census"]["exact_coordinate_and_signature"]
    rows=[]
    def add(f,b,sec,o,t,i,rt,rr,lev,why):
        rows.append(dict(SOURCE_FILE=f,SOURCE_BLOCK=b,SOURCE_SECTION=sec,SOURCE_OFFSET=o,TARGET_BLOCK=t,TARGET_INDEX=i,
                         REFERENCE_TYPE=rt,REMAP_REQUIRED=rr,EVIDENCE_LEVEL=lev,reason=why))
    for r in s6["rows"]:
        add(prefix,1770,"S6",r["key_offset"],1770,r["key"],"S5 edge key","NO","CONFIRMED",
            "OEM comparator proves the ID domain; edge IDs are stable under node-only remap.")
        add(prefix,1770,"S6",r["word_at3_offset"],"UNKNOWN","UNKNOWN","transferred word","UNKNOWN","UNKNOWN",
            "Opaque u16; stored in selector output but no established functional domain.")
        add(prefix,1770,"S6",r["source_offset"]+5,"UNKNOWN","UNKNOWN","opaque payload","UNKNOWN","UNKNOWN",
            "Exact copied byte extent known; internal fields not fully decomposed.")
    for r in remote:
        raw=mp0.raw_block(source,r["remote_block"])
        bounds=[a for a,n in struct.iter_unpack("<HH",raw[:44])]
        edge_offset=bounds[5]+14*r["remote_edge"]
        side=r["remote_side"]
        flag,index=(0x1000,6) if side=="A" else (0x2000,8)
        if not struct.unpack_from("<H",raw,edge_offset)[0]&flag or struct.unpack_from("<H",raw,edge_offset+index)[0]!=r["remote_s2_id"]:
            raise ValueError("archived external endpoint failed spot check")
        add(prefix,r["remote_block"],"S5",edge_offset+index,r["remote_block"],r["remote_s2_id"],"remote local S2 ordinal",
            "NO","CONFIRMED",f"Previous paired-signature result at EUZ1770 node {r['local_primary']}; raw endpoint flag and ordinal rechecked.")
    for l in ext["FEA"]["layers"]:
        c=l["candidate_windows"][0]
        add("EUZ.FEA","N/A",f"grid{l['level']}",c["record_disk_offset"],"N/A",c["payload_pointer"],
            "absolute FEA file offset","NO", "CONFIRMED","Adjacent internal pointers bound exact zlib stream; not a local MP0 ordinal.")
        add("EUZ.FEA","N/A",f"grid{l['level']}/payload",c["payload_pointer"],"UNKNOWN","UNKNOWN",
            "opaque feature payload","UNKNOWN","UNKNOWN","Selected geographic cell, decoded feature fields not exhaustively typed.")
    add("EUZ.RT","N/A","container","logical 84","N/A",22,"container logical type","NO","REJECTED",
        "Immediate 22 in unrelated mutable firmware-global comparison does not identify an MP0 node reference.")
    add("EUZ.RT","N/A","payload","post-header logical","UNKNOWN","UNKNOWN","opaque RT payload","UNKNOWN","UNKNOWN",
        "2713 bounded streams decoded; no validated field-to-S0 path.")
    add("other ranges outside scoped candidates","N/A","N/A","N/A","UNKNOWN","UNKNOWN","not examined","UNKNOWN","NOT_EXAMINED",
        "No broader full-disk scan; lack of observations does not prove absence.")
    with (out/"EXTERNAL_REFERENCE_TABLE.csv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    return rows

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("source","previous","out"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    if digest(a.source)!=EUZ:raise ValueError("unpinned EUZ")
    s4=json.loads((a.out/"S4_CONSUMERS.json").read_text())
    s6=json.loads((a.out/"S6_DEPENDENCIES.json").read_text())
    ext=json.loads((a.out/"RT_FEA_DEPENDENCIES.json").read_text())
    mp=json.loads((a.out/"S0_S4_MAPPING_VALIDATOR.json").read_text())
    table(a.source,a.out,a.previous)
    write(a.out/"PATCH_READINESS.json",dict(ONE_STREET_PATCH_READY=decision(s4,s6,ext,mp),
        S4_FULL_SEMANTICS="UNKNOWN",S0_S4_DENSE_MAPPING="VERIFIED_HOST_MODEL",
        S6_KEY="VERIFIED_S5_NOT_S0",S6_OPAQUE="UNKNOWN",RT="UNKNOWN",FEA_PAYLOAD="UNKNOWN",
        OUTSIDE_AUDITED_NEIGHBORS="NOT_EXAMINED",mp0_written=False))
    write(a.out/"NATIVE_BOOT_AUDIT.json",dict(status="BLOCKED_NATIVE_BOOT",
        platform="Mac Executive attached",
        available={x:shutil.which(x) for x in ["qemu-system-sh4","qemu-sh4","gdb","lldb"]},
        existing="Recovered NavigationRem and ROM region maps; isolated p-code executor and offline research checkpoints.",
        missing=["Runnable compatible SH4 platform or actual hardware debugger session",
                 "Authentic initialized WinCE RAM/process mappings, KData, allocator and scheduler state or ability to boot them on the matching platform",
                 "Trace of a real map loader resolving the selected resource and EUZ block 1770 into a live buffer"],
        not_substituted=["KData","kernel allocator","worker readiness","scheduler"]))
