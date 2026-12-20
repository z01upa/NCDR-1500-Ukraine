#!/usr/bin/env python3
"""Read QEMU's realized R2D address-book. Never run a guest or read a device."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def inspect(exe):
    argv = [str(Path(exe).resolve()), "-machine", "r2d", "-cpu", "sh7751r",
            "-S", "-nodefaults", "-display", "none", "-serial", "none",
            "-monitor", "none", "-qmp", "stdio"]
    commands = [{"execute": "qmp_capabilities", "id": 1},
                {"execute": "query-status", "id": 2},
                {"execute": "human-monitor-command", "id": 3,
                 "arguments": {"command-line": "info mtree -f"}},
                {"execute": "query-status", "id": 4},
                {"execute": "quit", "id": 5}]
    p = subprocess.run(argv, input="".join(json.dumps(c)+"\n" for c in commands),
                       capture_output=True, text=True, timeout=30)
    if p.returncode:
        raise RuntimeError(p.stderr[:1200])
    responses = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
    replies = {r["id"]: r["return"] for r in responses if "id" in r and "return" in r}
    if set(replies) != set(range(1,6)):
        raise ValueError("Expected five successful QMP replies; inspect stderr and QEMU version")
    if any(replies[i]["running"] or replies[i]["status"] not in ("paused","prelaunch") for i in (2,4)):
        raise ValueError("Guest was not stopped")
    maps = re.split(r"(?m)^FlatView #\d+\s*$", replies[3].replace("\r\n","\n"))
    system = [s for s in maps if re.search(r'^ AS "memory", root: system\s*$',s,re.M)]
    if len(system) != 1:
        raise ValueError("No unique main system memory FlatView")
    ranges = [(int(m[1],16),int(m[2],16),m[3].strip()) for m in
              re.finditer(r"(?m)^\s*([A-Fa-f0-9]{8,16})-([A-Fa-f0-9]{8,16}) "
                          r"\(prio -?\d+, [^)]+\): ([^\r\n]+)$",system[0])]
    if not ranges or any(b>=c for (a,b,_),(c,d,_) in zip(ranges,ranges[1:])):
        raise ValueError("Invalid/system overlapping FlatView ranges")
    def at(address):
        found = [(a,b,n) for a,b,n in ranges if a<=address<=b]
        if not found:
            return None
        a,b,n = found[0]
        return {"first":f"{a:08x}","last":f"{b:08x}","region":n}
    selected = {f"{a:08x}":at(a) for a in (0x04000032,0x10000000,0x107fffff,
                0x10800000,0x11000001,0x12000000,0x12800000,0x13e00000,
                0x13e00060,0x14000000,0x1400080c,0x14001000,0x16000000,0x19800000)}
    for address, expected in ((0x04000032,"r2d-fpga"),(0x10000000,"sm501.local"),
                              (0x107fffff,"sm501.local"),(0x13e00000,"sm501"),
                              (0x13e00060,"sm501"),(0x14001000,"ide"),(0x1400080c,"ide")):
        reg=at(address)
        if reg is None or expected not in reg["region"].lower():
            raise ValueError(f"Positive {address:x}: {reg}")
    for address in (0x10800000,0x11000001,0x12000000,0x12800000,0x14000000,0x16000000,0x19800000):
        if at(address) is not None:
            raise ValueError(f"Expected no responding range at {address:x}: {at(address)}")
    if at(0x10000000)["last"]!="107fffff":
        raise ValueError("Unexpected populated VRAM end")
    return {"qemu_sha256":digest(exe),
            "qemu_version":next(r["QMP"]["version"]["qemu"] for r in responses if "QMP" in r),
            "status_before":replies[2]["status"],"status_after":replies[4]["status"],
            "sampled_flatview_entries":selected}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock",help="first ordinary qemu-system-sh4 binary")
    parser.add_argument("cumulative",nargs="?",help="optional second, different cumulative binary")
    args=parser.parse_args()
    first=inspect(args.stock)
    out={"schema":"omega022-stopped-flatview-v1","first":first,
         "machine":"r2d","cpu":"sh7751r","guest_executed":False,
         "device_reads":0,"oem_response_known":False,
         "full_cold_boot":False,"acceptance":"BLOCKER 001 / NO_GO"}
    if args.cumulative:
        other=inspect(args.cumulative)
        if first["qemu_sha256"] == other["qemu_sha256"] or first["sampled_flatview_entries"] != other["sampled_flatview_entries"]:
            raise ValueError("Not two distinct binaries with the same tested system map")
        out.update(second=other,same_tested_topology=True)
    print(json.dumps(out,indent=2,sort_keys=True))
if __name__=="__main__":
    main()
