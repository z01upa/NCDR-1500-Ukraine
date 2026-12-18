"""Check stock call targets and graph lane resource routing, without issuing a draw."""
import argparse
import json
from pathlib import Path
import struct

from grid_contract import mapped_runtime
from map_open import need
from replay_selector import pinned

BASE=0xfd1000
CALLS=(
    (0x105bf26,0x105bf1e,0x104a6b0),
    (0x104a6f6,0x104a6ee,0x101f808),
    (0x101f8a6,None,0x101f8d0),
    (0x101f942,None,0x102002c),
    (0x1020090,None,0x101fafc),
    (0x101fb34,0x101fb20,0x100d19c),
    (0x104a9dc,0x104a9cc,0x10605c8),
    (0x10605d2,None,0x1060620),
    (0x106065e,0x1060658,0x100d19c),
    (0x100d2b4,None,0x100dacc),
    (0x100daf4,None,0x100ce9c),
    (0x100dafc,None,0x100cf04),
    (0x100db5a,0x100db50,0x101e290),
    (0x100dba4,0x100db9c,0x101e4bc),
    (0x104aa04,None,0x104ab5c),
    (0x104acaa,0x104aca8,0x104bbb4),
    (0x104ad38,0x104ad34,0x10780d0),
)


def check(modules,source):
    code=pinned(modules,"NavigationRem.dll",0,
                "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9")
    def h(pc):return struct.unpack_from("<H",code,pc-BASE)[0]
    def w(pc):return struct.unpack_from("<I",code,pc-BASE)[0]
    def literal(pc):
        ins=h(pc)
        need((ins>>12)==0xd,"not PC-relative MOV.L")
        return w(((pc+4)&-4)+4*(ins&255)),(ins>>8)&15
    checked=[]
    for pc,loader,expected in CALLS:
        ins=h(pc)
        if loader is None:
            need(ins>>12==0xb,"not a BSR")
            disp=ins&0xfff
            actual=pc+4+2*(disp-0x1000 if disp&0x800 else disp)
        else:
            actual,r=literal(loader)
            need(ins==0x400b|(r<<8),"not JSR via loaded register")
        need(actual==expected,"unexpected stock call target")
        checked.append([hex(pc),hex(actual)])
    need(literal(0x104a6f4)==(0x104a9a0,6),"unexpected graph viewport callback")
    need(h(0x104a6cc)==0xe15f and h(0x104a6ce)==0x4100 and
         h(0x104a6d0)==0x3010 and h(0x104a6d2)==0x8915,"unexpected +32 check")
    need(h(0x107813c)==0x5117 and h(0x107813e)==0x410b,"unexpected surface virtual call")
    need((h(0x101fc54),h(0x101fc56),h(0x101fc58))==(0xe044,0x028e,0x420b),
         "unexpected dynamic callback site")
    need((h(0x105bf24),h(0x104a6f2),h(0x101f870))==(0xe600,0xe708,0x0fa6),
         "unexpected graph level, mode or callback storage")
    need(literal(0x104b4e0)==(0x1017018,0) and literal(0x104b778)==(0x10e0360,1)
         and (h(0x1017058),h(0x101705c))==(0x5228,0x2922),"unexpected +32 producer/reader")
    vm=mapped_runtime(modules,source)
    levels={}
    for l in range(5):
        vm.run(b"",entry=0x100ce9c,allowed=(0x100ce9c,0x100cf02),
               abi={"r4":l,"r5":8})
        cl=vm.regs()["r0"]
        vm.run(b"",entry=0x100cf04,allowed=(0x100cf04,0x100cf3a),
               abi={"r4":l,"r5":cl})
        levels[str(l)]={"internal":cl,"kind":vm.regs()["r0"]}
    need(levels["0"]["kind"]==32,"graph level zero cannot select MP0")
    return {"release":"NO_GO","static_call_sites":checked,"input_mode_8_routing":levels,
            "callback":"0x104a9a0","direct_graph_cover_skipped_when_fea_32_is":190,
            "surface_vtable_byte_offset":28,"runtime_draw_invoked":False}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--vm",type=Path,required=True)
    p.add_argument("--modules",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(check(a.modules,a.vm),indent=2,sort_keys=True))
