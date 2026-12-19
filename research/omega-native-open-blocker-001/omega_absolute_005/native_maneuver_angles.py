"""Stock RO-bound maneuver angle ABI; synthetic numeric operands, no route."""
from argparse import ArgumentParser
import json
from pathlib import Path
import platform
import struct
import sys

from native_colocation_storage import EXTRA
from native_junction import BASE, HELPERS, TREE, hs, need, w16, w32

STOCK = (
    ("NavigationRem.dll", 0, 0xfd1000, "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"),
    ("NavigationRem.dll", 2, 0x10d7000, "f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3"),
    ("nmicore_ce.dll", 0, 0xf91000, "759c2aaf78bffb5f1237216ed893d3f75f5775d644c531ff383c3eaea6075ebf"),
    ("nmicore_ce.dll", 2, 0xfb8000, "5fbaf3459c60ededada4ea9a1188c1ed6a2e760a45179e2f4ba0dc111386bc51"),
    (EXTRA[0][0], EXTRA[0][1], EXTRA[0][2], EXTRA[0][-1]),
    (EXTRA[1][0], EXTRA[1][1], EXTRA[1][2], EXTRA[1][-1]),
)
CUT = (
    # Name, route record field/call literal and IAT, setter/getter storage,
    # consumer getter literal and IAT, normalization slice/genuine bypass.
    ("Angle", 8, 0xfe3544, 0x10d7358, 0x15a713c, 0x15a7154, 0x15a6f5c, 0x15a6f66, 0x38,
     0xf9e938, 0xfb80e4, 0xf9e88e, 0xf9e89e),
    ("NextAngle", 12, 0xfe354c, 0x10d7348, 0x15a7160, 0x15a7178, 0x15a6f70, 0x15a6f7a, 0x3c,
     0xf9ea88, 0xfb80dc, 0xf9e9d4, 0xf9e9e4),
)


def run(repo, modules):
    helper = repo / TREE / "one_road/s4_field_291.py"
    need(hs(helper.read_bytes()) == HELPERS["one_road/s4_field_291.py"], "wrong VM revision")
    sys.path.insert(0, str(helper.parent))
    import s4_field_291 as L
    sections = {}
    pins = {}
    for name, idx, base, pin in STOCK:
        raw = (modules / name / f"section_{idx}.bin").read_bytes()
        need(hs(raw) == pin, "wrong stock bytes: " + name)
        sections[base] = raw
        pins[name + ":" + str(idx)] = pin

    def rd(a, n):
        for base, raw in sections.items():
            if base <= a <= base + len(raw) - n:
                return raw[a-base:a-base+n]
        raise ValueError(f"out of stock image: {a:#x}/{n}")

    def dword(a):
        return w32(rd(a, 4), 0)

    # Read the immutable on-ROM export directory, not a label guessed from
    # the branch shape. It is contained in the CommonData O32 read-only section.
    common_base = 0x15a0000
    d = 0x15ab120
    _, _, _, _, _, ordinal_base, functions, count, targets, names, ords = struct.unpack("<IIHHIIIIIII", rd(d, 40))
    need(0 < count <= functions <= 4096, "CommonData export extent")
    exports = {}
    for i in range(count):
        pointer = common_base+dword(common_base+names+4*i)
        chars = []
        while b := rd(pointer+len(chars), 1):
            need(len(chars) < 512, "export name bound")
            chars.append(b)
            if b == b"\0":
                break
        index = w16(rd(common_base+ords+2*i, 2), 0)
        need(index < functions, "export ordinal bound")
        name = b"".join(chars[:-1]).decode("ascii")
        exports[name] = (ordinal_base+index,common_base+dword(common_base+targets+4*index))

    static = []
    for (name, field, lit, iat, set_at, store_at, get_at, read_at, member, nmi_lit,
         nmi_iat, nmi_from, nmi_bypass) in CUT:
        sk = f"?Set{name}@CoManeuver@@QAAXJ@Z"
        gk = f"?Get{name}@CoManeuver@@QBAJXZ"
        need((dword(lit),dword(iat), exports[sk][1]) == (iat,set_at,set_at) and
             (dword(nmi_lit),dword(nmi_iat), exports[gk][1]) == (nmi_iat,get_at,get_at),
             "stock import/export identity changed")
        static.append(dict(exported_setter=sk, exported_getter=gk, route_record_offset=field,
                           commondata_storage_offset=member, set_address=f"0x{set_at:08x}",
                           get_address=f"0x{get_at:08x}", nmi_comparator_start=f"0x{nmi_from:08x}"))

    class V(L.VM):
        def read(self,a,n):
            for base, raw in sections.items():
                if base <= a <= base+len(raw)-n:
                    b=raw[a-base:a-base+n]
                    self.reads.append(dict(addr=a,size=n,value=int.from_bytes(b,"little")))
                    return b
            return super().read(a,n)

    def vm():
        return V(b"")

    # Start in GetSingleManoeuvre's unsigned count guard, after trace and object
    # prologue. Fabricated numbers below are own synthetic scalar control inputs,
    # not real maneuvers, status, allocator or object construction.
    a,b=L.NODE,L.NODE+0x400
    raw_words = ((0,1999), (1998,1997), (2000,0xffffffff))
    raw=b"".join(struct.pack("<IIIIII",0x77,0x88,x,y,0x99,0xaa) for x,y in raw_words)
    def setup(q):
        q.put(a,b"\xa5"*16+struct.pack("<II",len(raw_words),b))
        q.put(b,raw)

    results=[]
    for i,(cur,nxt) in enumerate(raw_words):
        args=[]
        for j,(origin,limit,out) in enumerate(((0xfe347c,0xfe34a0,cur),(0xfe34a2,0xfe34b2,nxt))):
            _,field,_,_,target,write,_,read,member,_,_,nmi_origin,nmi_bypass = CUT[j]
            q=vm(); reads=[]
            q.run(b"",entry=origin,allowed=(origin,limit),abi={"r9":a,"r10":i if j==0 else 24*i},
                  setup=setup,output_size=0,stop_at=target,observer=reads.append,
                  watch=((b,b+len(raw),"synthetic numeric rows"),))
            got=q.regs()
            need(got["r10"] == 24*i and got["r5"] == out>>1 and got["r4"]==L.STACK+28,
                 "native numerical call contract")
            need(len(reads)==1 and reads[0]["addr"]==b+24*i+field and reads[0]["value"]==out,
                 "wrong original move source address")
            x=vm(); guard=b"\x72"*80
            x.run(guard,entry=write,allowed=(write,write),abi={"r0":a,"r9":got["r5"]},
                  output_size=0,stop_at=write+2)
            content=x.read(a,80)
            need(content==guard[:member]+struct.pack("<I",out>>1)+guard[member+4:],
                 "unexpected member storage balance")
            x=vm()
            x.run(content,entry=read,allowed=(read,read),abi={"r0":a},output_size=0,stop_at=read+2)
            value=x.regs()["r0"]
            need(value==out>>1,"native angle member readback")
            nmi=vm(); take=(value==999)
            nmi.run(b"",entry=nmi_origin,allowed=(nmi_origin,nmi_bypass-2),
                    abi={"r0":value,"r10":a},output_size=0,stop_at=target if take else nmi_bypass)
            if take:
                need(nmi.regs()["r5"]==0xffffffff and nmi.regs()["r4"]==a,
                     "consumer sentinel did not become -1")
            args.append(dict(input_word=out, came_from_record_offset=field, numeric_abi_value=value,
                             stock_projection_steps=q.steps, consumer_steps=nmi.steps,
                             nmi_replaces_exact_999_with_minus_1=take))
        results.append(dict(synthetic_record_index=i, angles=args))
    negatives=[]
    for i in (len(raw_words),0xffffffff):
        n=vm()
        trace=[]
        n.run(b"",entry=0xfe347c,allowed=(0xfe347c,0xfe3480),
              abi={"r9":a,"r10":i},setup=lambda q:q.put(a+16,struct.pack("<I",len(raw_words))),
              output_size=0,stop_at=0xfe3482,observer=trace.append,
              watch=((a,a+24,"caller count only"),(b,b+len(raw),"unmapped fixture buffer")))
        need(len(trace)==1 and trace[0]["addr"]==a+16 and trace[0]["size"]==4,
             "out-of-bounds index observed actual row dereference")
        negatives.append(dict(unsigned_index=i, branch_before_record_pointer=True, instruction_steps=n.steps))
    return dict(schema="mf005-native-maneuver-angle-slices-v1",base_commit=BASE,release="NO_GO",
                stock_section_fingerprints=pins, exported_angle_contract=static,
                angle_unit_or_vehicle_path_proved=False, analogs=results,unsigned_count_negatives=negatives,
                scope="stock read/shift/store/getter/consumer cuts on synthetic scalar ABI only",
                real_route_instance=False, stock_route=False, voice=False,
                system_service_return_substituted=False)


if __name__ == "__main__":
    import pypcode
    if sys.flags.optimize or pypcode.__version__ != "3.3.3" or platform.python_version_tuple()[:2] != ("3","12"):
        raise SystemExit("Use Python 3.12 and PyPcode 3.3.3 without -O")
    p=ArgumentParser(description=__doc__)
    for k in ("repo","modules"):
        p.add_argument(k,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
