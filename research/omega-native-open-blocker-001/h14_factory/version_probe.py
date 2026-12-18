"""Run the stock MP0 compatibility predicate, without a loader/provider."""
import argparse
from hashlib import file_digest
import json
from pathlib import Path
import struct

from grid_contract import mapped_runtime
from map_open import ISOS, directory, entry, need, profile, read


def replay(modules,source,word):
    need(len(word)==16,"expected 16-byte MP0 field")
    vm=mapped_runtime(modules,source)
    nav=(0x1017934,0x1017a0e)
    core=(0x1fa1000,0x1fe0000)
    target,out,expected=0x17100000,0x17100040,0x17100100
    initial=lambda m:m.put(target,word)
    vm.run(b"",entry=0x10179f0,allowed=nav,allowed_extra=(core,),
           abi={"r4":expected},setup=initial,budget=2000)
    literal=vm.read(expected,5)
    need(literal==b"4.4.\0","unexpected native comparison literal")
    def setup(m):
        initial(m)
        m.put(expected,literal)
        m.put(out,struct.pack("<I",0xAABBCCDD))
    vm.run(b"",entry=0x101796c,allowed=nav,allowed_extra=(core,(0xff88a4,0xff88a8)),
           abi={"r4":target,"r5":expected,"r6":out},setup=setup,budget=2000)
    status=struct.unpack("<i",struct.pack("<I",vm.regs()["r0"]))[0]
    result,=struct.unpack("<I",vm.read(out,4))
    return {"status":status,"matches":None if result==0xAABBCCDD else bool(result)}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm",type=Path,required=True)
    parser.add_argument("--modules",type=Path,required=True)
    parser.add_argument("--benelux",type=Path,required=True)
    parser.add_argument("--profile",action="append",required=True)
    args=parser.parse_args()
    inputs={}
    with args.benelux.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ISOS["7184"],"wrong BeNeLux")
        db=directory(f,directory(f,entry(read(f,32768,2048)[156:]))["DB"])
        [(o,n)]=[span for key,span in db.items() if key.endswith(".MP0")]
        inputs["7184"]=read(f,o+64,16)
    for spec in args.profile:
        k,p=spec.split("=",1)
        graph,_=profile(k,Path(p))
        inputs[k]=graph[64:80]
    inputs["negative_compatibility"]=b"4.3.1\0".ljust(16,b"\0")
    results={k:replay(args.modules,args.vm,v) for k,v in inputs.items()}
    need(results["7184"]=={"status":0,"matches":True},"positive control failed")
    need(results["negative_compatibility"]=={"status":0,"matches":False},"mismatch did not reject")
    need(all(results[k]=={"status":-1,"matches":None}
             for k in results if k not in {"7184","negative_compatibility"}),"author inputs unexpectedly pass")
    print(json.dumps({"release":"NO_GO","scope":"compatibility predicate alone; no registration",
                      "results":results},indent=2,sort_keys=True))


if __name__=="__main__":
    main()
