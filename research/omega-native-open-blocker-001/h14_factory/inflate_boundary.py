"""Run the stock FEA inflater only as far as a real, unprovided CE service."""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import struct

from cell_open import unpack_cell
from map_open import ISOS, directory, entry, need, read
from replay_selector import pinned, public_vm


def reproduce(iso,modules,source):
    def n(i,h):
        return pinned(modules,"NavigationRem.dll",i,h)
    def c(i,h):
        return pinned(modules,"coredll.dll",i,h)
    nav=n(0,"91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9")
    core=c(0,"9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f")
    blocks=(
        (0xfd1000,nav),(0x1fa1000,core),
        (0x10b4000,n(1,"87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751")),
        (0x10d7000,n(2,"f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3")),
        (0x1fe1000,c(1,"9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd").ljust(420,b"\0")),
        (0x1fe2000,c(2,"eca6e42cb69ab3705874b6d84bcef949c0fb739e54f8e0529492d49332e4c465").ljust(8280,b"\0")),
    )
    with iso.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ISOS["7184"],"not pinned BeNeLux")
        db=directory(f,directory(f,entry(read(f,32768,2048)[156:]))["DB"])
        [(b,size)]=[span for name,span in db.items() if name.endswith(".FEA")]
        o,=struct.unpack(">I",read(f,b+172,4))
        a,logical,count,z=struct.unpack(">IIHI",read(f,b+o+2825*10,14))
        need(0<=a<z<=size and count>0,"invalid original cell")
        payload=read(f,b+a,z-a)
    need(sha256(payload).hexdigest()=="97d8899bb408748d45d910a805b86fbe77eeca9c8595017877cc3edbee822091",
         "wrong control cell")
    host=unpack_cell(payload,logical)
    class Stock(public_vm(source)):
        def read(self,o,n):
            for start,raw in blocks:
                if start<=o<=start+len(raw)-n and not any(o+i in self.mem for i in range(n)):
                    return raw[o-start:o-start+n]
            return super().read(o,n)
    vm=Stock(nav)
    try:
        vm.run(payload,entry=0x1053ed0,
               abi={"r4":0x11000000,"r5":logical,"r6":0x10000000,"r7":len(payload)},
               allowed=(0xfd1000,0xfd1000+len(nav)-1),
               allowed_extra=((0x1fa1000,0x1fa1000+len(core)-1),),
               setup=lambda v:v.put(0x12000000,bytes(4096)),output_size=logical,budget=10000)
    except ValueError as error:
        need(str(error)=="external control transfer fffffde7" and vm.pc==0x1fa8da6,
             f"unexpected stop {vm.pc:#x}: {error}")
        return {"release":"NO_GO","stored":len(payload),"logical":logical,
                "host_decode_sha256":sha256(host).hexdigest(),"stock_inflate_succeeded":False,
                "stopped_after_steps":vm.steps,"last_instruction":hex(vm.pc),
                "kernel_target":"0xfffffde7","coredll_export":"GetTickCount","export_ordinal":535}
    raise ValueError("stock boundary changed; do not classify this as accepted")


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--benelux",type=Path,required=True)
    ap.add_argument("--modules",type=Path,required=True)
    ap.add_argument("--vm",type=Path,required=True)
    args=ap.parse_args()
    print(json.dumps(reproduce(args.benelux,args.modules,args.vm),indent=2,sort_keys=True))
