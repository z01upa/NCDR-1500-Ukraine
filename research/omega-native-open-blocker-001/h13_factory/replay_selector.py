"""Run the stock, pure SH-4 scale-selector on decoded descriptors; not a media-open test."""
import argparse
import json
from pathlib import Path
import struct
from hashlib import sha256

from map_open import native_scale_keys, profile, scale_overlay


def pinned(root,module,index,digest):
    data=(root/module/f"section_{index}.bin").read_bytes()
    if sha256(data).hexdigest()!=digest:
        raise ValueError("wrong stock section")
    return data


def public_vm(path):
    # Reuse only the VM from the pinned public NCDR-224 tool.
    # Add one standard p-code opcode to the harness, not to any stock code.
    raw=path.read_bytes().rstrip(b"\n")+b"\n"
    if sha256(raw).hexdigest()!="622d0ed385d4686723d424c052fd661c0f2faed6ffab05386f307f562cb49f3f":
        raise ValueError("wrong public VM source")
    source=raw.decode()
    const=source.split("ENTRY=",1)[1].split("\n\ndef decode",1)[0]
    vm=source.split("class VM:",1)[1].split("\n\ndef replay",1)[0]
    marker='                elif name=="COPY":v=a[0]'
    if vm.count(marker)!=1:
        raise ValueError("unexpected VM dispatch")
    vm=vm.replace(marker,'                elif name=="INT_CARRY":v=(a[0]+a[1]) >= (1 << (8*ins[0].size))\n'+marker)
    space={"struct":struct}
    exec("ENTRY="+const+"\n\nclass VM:"+vm,space)
    return space["VM"]


def run(root,image,profile_id,archive,vm_source):
    read=lambda i,h: pinned(root,"NavigationRem.dll",i,h)
    text=read(0,"91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9")
    ro=read(1,"87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751")
    data=read(2,"f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3")
    core=pinned(root,"coredll.dll",0,"9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f")
    const=pinned(root,"coredll.dll",1,"9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd").ljust(420,b"\0")
    mapped=((0xfd1000,text),(0x10b4000,ro),(0x10d7000,data),(0x1fa1000,core),(0x1fe1000,const))

    class Native(public_vm(vm_source)):
        def read(self,a,n):
            if all(a+i in self.mem for i in range(n)):
                return super().read(a,n)
            for base,raw in mapped:
                if base<=a<a+n<=base+len(raw):
                    return raw[a-base:a-base+n]
            return super().read(a,n)

    vm=Native(text)

    def call(pc,arg,snapshot=None):
        vm.run(b"",entry=pc,allowed=(0xfd1000,0x10b4000),
               allowed_extra=[(0x1fa1000,0x1fa1000+len(core)-1)],abi={"r4":arg},
               setup=lambda m:m.mem.update(snapshot or {}),budget=12000)
        return vm.regs()["r0"]

    _,author=profile(profile_id,archive)
    output=scale_overlay(author,native_scale_keys(image.read_bytes()))
    results={}
    for label,payload in (("h6",author),("h13_disabled",output)):
        count,=struct.unpack_from(">I",payload,88)
        words=struct.unpack_from(f">{19*count}I",payload,100)
        prepared=struct.pack(f"<{19*count}I",*words)
        cases=[]
        for pr in range(3):
            call(0x100ac2c,pr)
            # Procedure inputs: a host-decoded descriptor table; no stock call
            # is hooked, no file-open result, provider status or UI is faked.
            vm.put(0x1137200,struct.pack("<I",0x17000000))
            vm.put(0x11371f8,struct.pack("<I",count))
            vm.put(0x17000000,prepared)
            state=vm.mem.copy()
            cases.append([call(0x1016f80,i,state) for i in range(13)])
        results[label]=cases
    expected=[0,0,0,0,1,1,1,2,2,3,3,3,3]
    if results["h13_disabled"]!=[expected]*3 or any(
        0<=word<4 for row in results["h6"] for word in row
    ):
        raise ValueError("unexpected stock selector behavior")
    return {"profile":profile_id,"scope":"isolated selector, decoded descriptors, no file/viewport",
            "release":"NO_GO","h6_in_range_returns":0,"h13_in_range_returns":39,"h13_slots":expected}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("modules",type=Path)
    p.add_argument("image",type=Path)
    p.add_argument("profile",choices=("kharkiv","greater"))
    p.add_argument("archive",type=Path)
    p.add_argument("vm_source",type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.modules,a.image,a.profile,a.archive,a.vm_source),indent=2))
