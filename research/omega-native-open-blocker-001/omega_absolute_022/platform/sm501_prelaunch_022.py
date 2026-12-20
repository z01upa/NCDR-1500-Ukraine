#!/usr/bin/env python3
"""Exactly two documented reads on an idle R2D SM501; no OEM image or input address."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

def run(exe):
    # Fixed public R2D system-register addresses; deliberately no arbitrary address interface.
    reg={"sm501_deviceid":0x13e00060,"sm501_dram_control":0x13e00010}
    ops=[("qmp_capabilities",{}),("query-status",{})]
    ops += [("human-monitor-command",{"command-line":f"xp /1wx 0x{v:08x}"}) for v in reg.values()]
    ops.extend([("query-status",{}),("quit",{})])
    p=subprocess.run([str(Path(exe).resolve()),"-M","r2d","-cpu","sh7751r","-S",
                      "-nodefaults","-display","none","-serial","none","-monitor","none","-qmp","stdio"],
                     input="".join(json.dumps({"execute":e,"arguments":a,"id":i})+"\n" for i,(e,a) in enumerate(ops)),
                     capture_output=True,text=True,timeout=30,check=True)
    rr=[json.loads(line) for line in p.stdout.splitlines() if line.strip()]
    vals={r["id"]:r["return"] for r in rr if "id" in r and "return" in r}
    if set(vals)!=set(range(6)) or any(vals[i]["running"] or vals[i]["status"]!="prelaunch" for i in (1,4)):
        raise ValueError("Unexpected QMP results or guest execution")
    result={}
    for i,(name,addr) in enumerate(reg.items(),2):
        m=re.fullmatch(r"\s*([a-fA-F0-9]+):\s+0x([a-fA-F0-9]+)\s*",vals[i])
        if not m or int(m[1],16)!=addr:
            raise ValueError("Wrong read location or HMP format")
        result[name]=int(m[2],16)
    if result["sm501_deviceid"]>>16 != 0x0501:
        raise ValueError("Unexpected chip identification")
    # drivers/mfd/sm501.c in Linux v6.12, size table and initializer. Not guest execution.
    sizes={0:4,1:8,2:16,3:32,4:64,5:2}
    sel=(result["sm501_dram_control"]>>13)&7
    with Path(exe).open("rb") as binfile:
        sha=hashlib.file_digest(binfile,"sha256").hexdigest()
    return {"binary_sha256":sha,"register_values":{k:f"0x{v:08x}" for k,v in result.items()},
            "linux_v612_size_code":sel,"linux_v612_table_value_MiB":sizes[sel],
            "status_before":vals[1]["status"],"status_after":vals[4]["status"]}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("stock");p.add_argument("cumulative");args=p.parse_args()
    a,b=run(args.stock),run(args.cumulative)
    if a["binary_sha256"]==b["binary_sha256"] or a["register_values"]!=b["register_values"]:
        raise ValueError("Expected distinct binaries and equal R2D device samples")
    d={"schema":"omega022-r2d-sm501-prelaunch-v1","stock":a,"cumulative":b,
       "linux_driver_git_blob":"b3592982a83b55f68948cfc54e499f2f9bd6e1c0",
       "linux_driver_executed":False,"actual_Siemens_reads":0,"oem_configuration_supplied":False,
       "reset_completed_on_physical_board":False,"guest_instructions_executed":0,"acceptance":"BLOCKER 001 / NO_GO"}
    print(json.dumps(d,indent=2,sort_keys=True))
if __name__=="__main__":
    main()
