"""Observe the actual R2D bus map with no attached OEM data, then compare pinned evidence."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess

from r2d_video_mf7 import BASELINE, HELPER_PIN, MODEL_PINS, read_sha, require

RESET_PIN="467049b9d00a2a7734ad9d6b6063516d8a592561f4a43e38ebff623c85b14a04"
OEM_PIN="e2ad277a331eefe8a5889de779b3ca9b2f879f6b7caef7361a598b58547468c1"
REGION = re.compile(r"^\s*([0-9a-f]{16})-([0-9a-f]{16})\s+\(prio \d+, (i/o|romd|ram)\): (\S+)\s*$",
                    re.M)
LAYOUT = {
    "r2d.flash":(0,0xffffff,"romd"),
    "r2d-fpga":(0x04000000,0x0400003f,"i/o"),
    "sm501.local":(0x10000000,0x107fffff,"ram"),
    "sm501.mmio":(0x13e00000,0x13ffffff,"i/o"),
    "ide-mmio.2":(0x1400080c,0x1400080f,"i/o"),
    "ide-mmio.1":(0x14001000,0x1400101f,"i/o"),
}


def parse(native):
    rows = {}
    for a,b,kind,name in REGION.findall(native):
        if name not in LAYOUT:
            continue
        row=(int(a,16),int(b,16),kind)
        require(name not in rows or rows[name]==row,"ambiguous board projection")
        rows[name]=row
    require(rows==LAYOUT,"no exact observed R2D hardware map")
    return rows


def run(a,qmp):
    cmd=[a.qemu,"-M","r2d","-S","-nodefaults","-nic","none","-display","none",
         "-serial","none","-monitor","none","-qmp","stdio"]
    if a.qemu_data:
        cmd += ["-L",a.qemu_data]
    p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try:
        with qmp(p) as m:
            expected="0xa0000000"
            require(m.pc()==expected,"unexpected reset PC")
            raw=m.do("human-monitor-command",**{"command-line":"info mtree"})
            rows=parse(raw)
            require(m.pc()==expected,"idle CPU unexpectedly executed")
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    reset=json.loads(a.reset.read_text())
    oem=json.loads(a.oem.read_text())
    require(reset["reset_bytes_present"] is False and reset["actual_handoff_proved"] is False,
            "reset evidence advanced: do not retain previous ruling")
    w0,w1=oem["stock_ddi_projected_physical_windows"]
    require(w1==rows["r2d-fpga"][0] and not rows["sm501.mmio"][0]<=w0<=rows["sm501.mmio"][1],
            "cannot claim prior graphics overlap")
    optical=oem["stock_optical_projected_physical_windows"]
    require(all(not (r0<k+256 and k<=r1) for (r0,r1,_) in [rows["ide-mmio.1"],rows["ide-mmio.2"]]
                for k in optical), "need to reassess new optical mapping")
    return dict(baseline=BASELINE,execution="live QEMU monitor map with CPU paused at reset",
                qemu_executable_sha256=MODEL_PINS["deb13_10.0.13"],
                pinned_previous_oem_mapping_sha256=OEM_PIN,pinned_previous_oem_reset_sha256=RESET_PIN,
                physical_map={k:dict(first=hex(a),last=hex(b),kind=x) for k,(a,b,x) in rows.items()},
                stock_ready_mapping_observed=False,stock_ddi_vram_at_r2d_fpga=True,
                stock_optical_windows_match_r2d=False,reset_pc=expected,
                existing_oem_transport_has_reset_bytes=False,candidate_handoff_from_previous=reset["candidate_handoff"],
                actual_oem_handoff_proved=False,
                oem_started=False,oem_iso_opened=False,native_gate_advanced=False,release="NO_GO")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("reset",type=Path)
    p.add_argument("oem",type=Path)
    p.add_argument("helper",type=Path)
    p.add_argument("--qemu",default="qemu-system-sh4")
    p.add_argument("--qemu-data")
    a=p.parse_args()
    require(read_sha(a.reset)==RESET_PIN and read_sha(a.oem)==OEM_PIN and read_sha(a.helper)==HELPER_PIN,
            "one or more old evidence pins differ")
    exe=subprocess.check_output(["which",a.qemu],text=True).strip()
    require(read_sha(exe)==MODEL_PINS["deb13_10.0.13"],"unverified emulator")
    print(json.dumps(run(a,runpy.run_path(str(a.helper))["QMP"]),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
