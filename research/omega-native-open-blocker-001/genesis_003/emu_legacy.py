#!/usr/bin/env python3
"""Apply the same authored test cases to the existing unmodified lab interpreter."""
from argparse import ArgumentParser
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import runpy
import struct
from tempfile import TemporaryDirectory

from emu_sh4 import build, MMU_FIELDS, TMU_FIELDS

VM_PIN = '9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
P2_RECEIPT = 0xAC008000
BASE = 0xA0000000

def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("vm", type=Path)
    p.add_argument("--binutils-prefix", default="sh4-linux-gnu-")
    a = p.parse_args()
    if sha256(a.vm.read_bytes()).hexdigest()!=VM_PIN or version("pypcode")!="3.3.3":
        raise ValueError("expected pinned interpreter and PyPcode 3.3.3")
    VM = runpy.run_path(str(a.vm))["VM"]
    results={}
    with TemporaryDirectory(prefix="g3-flatvm-authored-") as d:
        for family, cid, end, fields in (
            ("mmu",1,"idle",MMU_FIELDS),
            ("mmu",4,"idle",MMU_FIELDS),
            ("tmu0",1,"done",TMU_FIELDS),
        ):
            flash, identity, syms = build(a.binutils_prefix,family,cid,Path(d))
            with flash.open("rb") as f:
                code=f.read(identity["bytes"])
            fmt=struct.Struct("<" + "I"*len(fields))
            v=VM(code)
            v.base=BASE
            def init(machine):
                # Usual clean *output scratch*, no mapped register or external device responses.
                machine.put(P2_RECEIPT, bytes(fmt.size))
            exc=None
            try:
                v.run(b"",entry=BASE,allowed=(BASE,BASE+len(code)-8),budget=10000,
                      setup=init,stop_at=syms[end])
            except ValueError as e:
                exc=str(e)
            obs=dict(zip(fields,fmt.unpack(v.read(P2_RECEIPT,fmt.size))))
            results[f"{family}/{cid}"]=dict(authored_fixture=identity,fault=exc,
                                              reached_authored_end=exc is None,last_pc=v.pc,
                                              steps=v.steps,observed=obs)
    print(json.dumps(dict(scope="unchanged byte-addressed lab interpreter, authored code only",
        opened_oem_image=False, vm_sha256=VM_PIN, pypcode=version("pypcode"),cases=results),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
