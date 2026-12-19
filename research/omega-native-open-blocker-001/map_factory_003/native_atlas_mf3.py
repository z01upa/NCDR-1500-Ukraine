"""Execute no-hook Siemens Atlas leaves on SHA-verified original and author FEA.

All on-disk/ISO bytes are supplied as explicit local procedure inputs. No cold
read, metadata registration, renderer or native scene success is inferred.
"""
from argparse import ArgumentParser
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import sys

from atlas_mf3 import FEA_SHA, IMAGE_SHA, compile_overlay, digest, levels, need, pinned

NAV=0xfd1000
CORE=0x1fa1000
OUT=0x11000000
STACK=0x12001000
OBJECT=0x17100000
STATUS=0x1137208
DESCRIPTORS=0x17000000
PRE=0x49ac135e
TEXT_SHA="91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"
DATA_SHA="f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3"
VM_SHA="9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
FEA_BNL_SHA="dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b"
FEA_UK_SHA="c4bc7da2ac0ab3f1a4fda64b4a5876c4bdf5456bd607f152c1f42a0f6c47961e"
KOSMICHNA_RECORD="d5edbc2f96e28e0752e1e90be87162278bfcd04412ed1902bb1d98874f444fb6"

SIZES=(
    ("NavigationRem.dll",0,NAV,929724,TEXT_SHA),
    ("NavigationRem.dll",1,0x10b4000,140842,"87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751"),
    ("NavigationRem.dll",2,0x10d7000,497977,DATA_SHA),
    ("coredll.dll",0,CORE,259545,"9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f"),
    ("coredll.dll",1,0x1fe1000,420,"9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd"),
)


def runtime(repo, modules):
    h=repo/"research/omega-native-open-blocker-001"
    f=h/"one_road/s4_field_291.py"
    pinned(f,VM_SHA)
    spec=importlib.util.spec_from_file_location("mf3_native_leaf_vm",f)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mapped={}
    for name,i,addr,extent,expected in SIZES:
        body=pinned(modules/name/f"section_{i}.bin",expected)
        need(len(body)<=extent, "unexpected virtual extent")
        mapped[addr]=body.ljust(extent,b"\0")
    text=mapped[NAV]

    class ColdLocal(mod.VM):
        def read(self,a,n):
            for base,body in mapped.items():
                if base<=a<=base+len(body)-n:
                    return bytes(self.mem.get(i,body[i-base]) for i in range(a,a+n))
            return super().read(a,n)

    vm=ColdLocal(text)
    vm.base=NAV
    return vm,h


def cold_init(vm):
    """Pristine local mapped ROM/BSS, no external state or artificial input."""
    touched=[]
    try:
        vm.run(b"",entry=0x1016ef8,allowed=(NAV,0x10b3fff),
               allowed_extra=((CORE,0x1fe0fff),),budget=2000,output_size=0,
               watch=((0x11371a0,0x11371a0+92,"global header"),(STATUS,STATUS+4,"header status")),
               observer=touched.append)
    except ValueError as e:
        need(str(e)=="unmapped operand 00005808/4 at 00ffc68a", "unexpected untouched cold cut: "+str(e))
    else:
        raise ValueError("unexpected complete return without a stock runtime")
    offsets=[i-0x11371a0 for e in touched if e["kind"]=="WRITE" and e["addr"]<STATUS
             for i in range(e["addr"],e["addr"]+e["size"])]
    need(vm.steps==63 and sorted(offsets)==list(range(64,72)), "cold initialization differs")
    return dict(entry="0x1016ef8",stop="0x00ffc68a",missing_thread_context_address="0x5808",
                steps=vm.steps,default_header_offsets=sorted(offsets),read_completed=False,
                header_checks_reached=False,attained_live_runtime=False)


def header_projection(vm, header):
    """Execute data copy/BE projection only, immediately after the stock read boundary."""
    need(len(header)==92,"needs exact host-supplied 92-byte input")
    pre=bytes([0xa5])*92
    vm.run(b"",entry=0x1012fe0,stop_at=0x1013090,allowed=(0x1012fe0,0x101308e),
           allowed_extra=((0x101f670,0x101f6ba),(0xff87d8,0xff8910),(CORE,0x1fe0fff)),
           abi=dict(r8=OUT,r9=STACK+0x14),setup=lambda v:(v.put(STACK+0x14,header),v.put(OUT,pre)),
           budget=3000,output_size=92)
    obj=vm.read(OUT,92)
    for o in range(0,80,16):
        slot=header[o:o+16]
        n=(slot.index(0)+1) if 0 in slot else 16
        need(obj[o:o+16]==slot[:n]+pre[o+n:o+16],"stock string projection differs")
    need(struct.unpack_from(">III",header,80)==struct.unpack_from("<III",obj,80), "stock header BE words")
    return obj, vm.steps


def header_gate(vm, header):
    obj,projection=header_projection(vm,header)
    touched=[]
    def init(v):
        v.put(OUT,obj)
        v.put(STATUS,struct.pack("<I",PRE))
    try:
        vm.run(b"",entry=0x1016f1e,stop_at=0x1016f4a,allowed=(0x1016f1e,0x1016f48),
               allowed_extra=((CORE,0x1fe0fff),),abi=dict(r8=STATUS,r9=OUT,r10=OUT+64),setup=init,
               budget=3000,output_size=92,watch=((OUT,OUT+92,"header"),(STATUS,STATUS+4,"status")),
               observer=touched.append)
    except ValueError as e:
        if str(e)!="external control transfer 01016f72":
            raise
        target="0x1016f72"
    else:
        target="0x1016f4a"
    status=struct.unpack("<I",vm.read(STATUS,4))[0]
    writes=[(e["pc"],e["value"]) for e in touched if e["kind"]=="WRITE"]
    if target=="0x1016f4a":
        need(status==PRE and not writes, "unexpected native comparison decision")
        decision="BOTH_LOCAL_CHECKS_PASSED_NOT_ALLOCATED"
    elif writes==[("0x01016F30",0xffffffff)] or writes==[("0x01016F32",0xffffffff)]:
        need(status==0xffffffff,"magic branch did not record -1")
        decision="MAGIC_MISMATCH"
    elif writes==[("0x01016F46",0xffffffff)] or writes==[("0x01016F48",0xffffffff)]:
        need(status==0xffffffff,"version branch did not record -1")
        decision="MAJOR_FIELD_MISMATCH"
    else:
        raise ValueError(f"ambiguous native failure writes: {writes}")
    touched_offsets=sorted({i-OUT for e in touched if e["kind"]=="READ" and e["addr"]<OUT+92
                            for i in range(max(OUT,e["addr"]),min(OUT+92,e["addr"]+e["size"]))})
    return dict(projection_steps=projection, comparison_steps=vm.steps,decision=decision,
                stop_before=target, branch_status_writes=writes, observed_caller_header_read_offsets=touched_offsets,
                header_input_sha256=digest(header),table_allocation=False)


def select(vm, fea):
    n,=struct.unpack_from(">I",fea,88)
    need(n==4,"expected four explicit descriptor inputs")
    words=struct.unpack_from(f">{n*19}i",fea,100)
    declared=struct.pack(f"<{n*19}i",*words)
    seen=[]
    for profile in range(3):
        vm.run(b"",entry=0x100ac2c,allowed=(0x100ac2c,0x100ac98),abi={"r4":profile},
               budget=100,output_size=0)
        setup_state=vm.mem.copy()
        row=[]
        for slot in range(13):
            def init(m):
                m.mem.update(setup_state)
                m.put(0x11371a0+88,struct.pack("<I",n))
                m.put(0x1137200,struct.pack("<I",DESCRIPTORS))
                m.put(DESCRIPTORS,declared)
            vm.run(b"",entry=0x1016f80,allowed=(0x1016f80,0x1016fd8),
                   allowed_extra=((0x10178dc,0x10178f8),(0xff8910,0xff8914),(CORE,0x1fe0fff)),
                   abi=dict(r4=slot),setup=init,budget=5000,output_size=0)
            v=vm.regs()["r0"]
            row.append(v if v<n else None)
        seen.append(row)
    return dict(valid_assignments=sum(x is not None for y in seen for x in y),as_levels=seen)


def symbol_branch(vm, wire_kind):
    """Only the stock dispatcher prefix; ABI field +0x38 derived from the actual row."""
    need(wire_kind in (10,14,20,26,90,195),"not a reviewed discriminator input")
    marker=0x104b13e if wire_kind in (20,26) else 0x104aefa
    vm.run(b"",entry=0x104ae80,stop_at=marker,allowed=(0x104ae80,0x104aef8),
           abi=dict(r4=OBJECT),setup=lambda v:v.put(OBJECT+0x38,bytes([wire_kind])),
           budget=100,output_size=0)
    observed=vm.regs()["r8"]
    need(observed==int(wire_kind in (20,26)),"unexpected stock symbol discriminator")
    return dict(wire_kind=wire_kind,special_symbol_branch=bool(observed),
                stopped_before=hex(marker),steps=vm.steps,geometry_or_render_call=False)


def mask_slots(vm, row, nav_data):
    bits=nav_data[0x10d9b94-0x10d7000:0x10d9b94-0x10d7000+13]
    need(len(bits)==13 and all(x and x & (x-1)==0 for x in bits), "wrong stock mask slots")
    line=[]
    for bit in bits:
        try:
            vm.run(b"",entry=0x1013678,stop_at=0x1013684,allowed=(0x1013678,0x1013682),
                   abi={"r10":bit},setup=lambda v:v.put(STACK+0x13,row[16:17]),
                   budget=16,output_size=0)
        except ValueError as e:
            if str(e)!="external control transfer 01013706":
                raise
            eligible=False
        else:
            eligible=True
        need(eligible==bool(bit&row[16]), "unexpected mask filter")
        line.append(eligible)
    return dict(slot_bits=list(bits),tested_all_profile_slots=line, scope="only mask branch; no point allocation")


def stock_coords(vm, row):
    vm.run(row.raw[18:],entry=0x1013718,allowed=(0x1013718,0x1013886),
           abi=dict(r4=0x10000000,r5=OBJECT,r6=OUT),budget=350,output_size=16,
           setup=lambda v:v.put(OBJECT+4,struct.pack("<I",2)))
    result=vm.read(OUT,16)
    need(tuple(struct.iter_unpack("<ii",result))==row.shape, "stock FEA coordinates differ")
    return dict(points=2, steps=vm.steps, xy_le_sha256=digest(result), local_stock_decode=True,
                evidence_scope="caller-owned buffer, not drawn")


def run(repo, modules, image, bnl_iso, uk_iso, fea):
    vm,h=runtime(repo,modules)
    cold=cold_init(vm)
    sys.path[:0]=[str(h/x) for x in ("h14b_factory","h13_factory","h6_factory")]
    from taxonomy import cells, from_iso, raw_records
    from map_open import as_reader, fea as descriptors
    bnl=from_iso("7184",bnl_iso)
    uk=from_iso("7188",uk_iso)
    need(digest(bnl)==FEA_BNL_SHA and digest(uk)==FEA_UK_SHA,"wrong original FEA from verified discs")
    need(bnl[:92]==uk[:92] and bnl[:100]!=uk[:100], "original cross-edition prefix changed")
    overlay,_=compile_overlay(fea,image)
    # One field changed in memory solely to observe OEM refusal, never written.
    invalid_bnl=bytearray(bnl[:92]);invalid_bnl[64]=ord("9")
    gate={k: header_gate(vm,x[:92]) for k,x in (("benelux_unmodified",bnl),("uk_ireland_unmodified",uk),
          ("benelux_negative_major_control_host_only",invalid_bnl),("mf002_exact",fea),("mf003_detached",overlay))}
    need([g["decision"] for g in gate.values()]==
         ["BOTH_LOCAL_CHECKS_PASSED_NOT_ALLOCATED","BOTH_LOCAL_CHECKS_PASSED_NOT_ALLOCATED",
          "MAJOR_FIELD_MISMATCH","MAGIC_MISMATCH","MAGIC_MISMATCH"],
         "stock header A/B perturbed")
    picks={k: select(vm,x) for k,x in (("benelux_unmodified",bnl),("uk_ireland_unmodified",uk),("mf002_exact",fea),
                                  ("mf003_detached",overlay))}
    expected=[0,0,0,0,1,1,1,2,2,3,3,3,3]
    need(picks["mf002_exact"]["valid_assignments"]==0 and
         all(picks[k]["as_levels"]==[expected]*3 for k in("benelux_unmodified","uk_ireland_unmodified","mf003_detached")),
         "stock selector A/B perturbed")

    d=descriptors(as_reader(bnl),len(bnl))["levels"][0]
    controls={}
    for _,_,_,cell,k in cells(bnl,d):
        for row in raw_records(cell,k):
            t=row[0]
            if t in (14,20) and t not in controls:
                controls[t]=symbol_branch(vm,t)
        if len(controls)==2:break
    need(set(controls)=={14,20},"no original type controls")
    [author]=[t for t in next(iter(levels(fea)))[1] if (t.owner,t.ordinal)==(2296,9)]
    need(digest(author.raw)==KOSMICHNA_RECORD,"wrong geometry control")
    mask=mask_slots(vm,author.raw,pinned(modules/"NavigationRem.dll/section_2.bin",DATA_SHA))
    shape=stock_coords(vm,author)

    kind=author.raw[0]
    result=symbol_branch(vm,kind)
    need(result["special_symbol_branch"] and result==controls[20],"author does not follow the same typed branch")
    from pypcode import __version__ as engine
    return dict(scope="detached native post-read header projection and checks; native scale mapping and type branch only",
                engine_version=engine, baseline_fea_sha256=FEA_SHA,
                original_fea_sha256={"7184":FEA_BNL_SHA,"7188":FEA_UK_SHA},
                original_cross_edition=dict(common_92_byte_sha256=digest(bnl[:92]),
                    first_92_identical=True, header_100_diff_offsets=[i for i in range(100) if bnl[i]!=uk[i]],
                    proof="this prefix alone cannot discriminate the two stock editions"),
                detached_fea_sha256=digest(overlay), cold_fea_init=cold,header=gate,scale_selector=picks,
                author_kosmichna=dict(fea_cell=2296,record=9,logical_feature_sha256=KOSMICHNA_RECORD,
                    mp0_physical_key="0x00050018",local_mask=mask,local_points=shape),
                rendering_discriminator=dict(benelux=[controls[t] for t in (14,20)],mf002_exact=result),
                filesys_or_media_executed=False, live_registration=False, cid_frame=False,
                fake_success_status=False, installable=False,release="NO_GO")


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for name in ("repo","modules","addressed-rom","benelux-iso","uk-iso","fea"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(run(a.repo,a.modules,pinned(a.addressed_rom,IMAGE_SHA),a.benelux_iso,a.uk_iso,
                         pinned(a.fea,FEA_SHA)),indent=2,sort_keys=True))
