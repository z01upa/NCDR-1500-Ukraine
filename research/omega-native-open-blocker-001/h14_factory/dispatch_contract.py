"""Replay the Atlas kind switch up to, not through, rendering calls."""
import argparse
import json
from pathlib import Path
import struct

from replay_selector import pinned, public_vm

def replay(modules,vm_src):
    base=0xfd1000
    rom=pinned(modules,"NavigationRem.dll",0,
               "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9")
    class Native(public_vm(vm_src)):
        def read(self,a,n):
            if base<=a<=base+len(rom)-n:
                return rom[a-base:a-base+n]
            return super().read(a,n)
    vm=Native(rom)
    results={}
    frame,object_address=0x12005000,0x12006000
    for kind in (0x13,*range(0x14,0x1b),0x1b,0x23):
        special=0x14<=kind<=0x1a
        stop=0x104b198 if special else (0x104aeda if kind==0x23 else 0x104af08)
        data=bytearray(64)
        data[0x38]=kind
        data[0x14:0x16]=b"XX"
        def init(m):
            m.put(frame,struct.pack("<I",object_address))
            m.put(object_address,data)
        vm.run(b"",entry=0x104ae9e,allowed=(0x104ae9e,0x104aed8),
               allowed_extra=((0x104aef2,0x104af00),(0x104b13e,0x104b196)),
               stop_at=stop,budget=64,abi={"r14":frame},setup=init)
        value=vm.read(object_address+0x14,2)
        if value!=(bytes([kind+12,0]) if special else b"XX"):
            raise ValueError(f"stock switch mismatch for kind {kind}")
        results[str(kind)]={"label_prefix_hex":value.hex(),"stop_pc":hex(stop)}
    return {"release":"NO_GO","submits_graphics":False,"cases":results}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--modules",type=Path,required=True)
    p.add_argument("--vm",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(replay(a.modules,a.vm),indent=2,sort_keys=True))
