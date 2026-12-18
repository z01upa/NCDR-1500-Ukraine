"""Pinned, read-only original NavigationRem registration/read cut controls.

Nothing maps a kernel page, installs a service, simulates a provider or forces a
success return. Caller ABI is a direct isolated call, not a Windows CE session.
"""
from argparse import ArgumentParser
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
from struct import unpack_from

VM_SHA = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
NAV = 0xFD1000
REFS = 0x1138EF4
SECTIONS = (
    ("NavigationRem.dll",0,NAV,929724,"91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"),
    ("NavigationRem.dll",1,0x10B4000,140842,"87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751"),
    ("NavigationRem.dll",2,0x10D7000,497977,"f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3"),
    ("coredll.dll",0,0x1FA1000,None,"9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f"),
    ("coredll.dll",1,0x1FE1000,420,"9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd"),
)


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(b):
    return sha256(b).hexdigest()


def pin(path, expected):
    b=path.read_bytes()
    need(digest(b)==expected, "source pin mismatch: "+path.name)
    return b


def static(code):
    def op(pc):
        return unpack_from("<H",code,pc-NAV)[0]

    def lit(pc, target, reg):
        w=op(pc)
        need(w>>12==0xD and (w>>8)&15==reg,"MOV.L literal instruction drift")
        k=((pc+4)&~3)+4*(w&255)
        need(unpack_from("<I",code,k-NAV)[0]==target,"literal drift")
        return {"instruction":hex(pc),"target":hex(target)}

    def branch(pc,target,kind):
        w=op(pc)
        need(w>>(8 if kind in (0x89,0x8B,0x8D,0x8F) else 12)==kind,"branch opcode drift")
        bits=8 if kind in (0x89,0x8B,0x8D,0x8F) else 12
        off=w&((1<<bits)-1)
        signed=off-(1<<bits) if off&(1<<(bits-1)) else off
        need(pc+4+2*signed==target,"branch destination drift")
        return {"instruction":hex(pc),"target":hex(target)}

    def insn(pc,expected):
        need(op(pc)==expected,"instruction drift: "+hex(pc))

    literals = {
        "reference_count":lit(0xFFB570,REFS,4),
        "legacy_dbfm_stub":lit(0xFFB5BE,0x1016248,0),
        "legacy_dbfm_literal":lit(0xFFB5BC,0x10BD688,9),
        "outer_selects_zone_initializer":lit(0xFFA1A0,0x100FDA4,0),
        "zone_initializer_wrapper":lit(0x100FDA8,0x10120B0,0),
        "actual_zone_initializer":lit(0x101211C,0x1015E28,0),
        "actual_zone_literal":lit(0x1015E34,0x10BFD7C,4),
        "actual_zone_path_open":lit(0x1015E50,0x1054EC0,0),
        "cold_directory_init":lit(0xFFB668,0x101AA28,0),
        "first_version_header":lit(0xFFB694,0x10162CC,0),
        "compatibility_comparator":lit(0xFFB6A8,0x101796C,0),
        "subsequent_header_or_cache":lit(0xFFB6CC,0xFFB304,0),
        "candidate_header_cache_flag":lit(0xFFB312,0x10D8134,9),
        "candidate_header_cache_data":lit(0xFFB320,0x11505E0,5),
        "cold_region_header_decode":lit(0xFFB330,0x1012570,0),
        "read_header_through_rm":lit(0x1012594,0x101E4BC,0),
        "read_catalogue_through_rm":lit(0x101AFAC,0x101E4BC,0),
        "stock_caller_reset_count":lit(0xFFB29A,REFS,3),
        "descriptor_placement_caller":lit(0x100D27C,0x101A894,0),
        "main_initializer_selects_activation":lit(0xFFA1CC,0xFFB564,0),
    }
    branches = {
        "first_reference_selects_cold_start_after_increment":branch(0xFFB5AA,0xFFB5B2,0x8D),
        "nonfirst_reference_returns_without_setup":branch(0xFFB5AE,0xFFB6FA,0xA),
        "cache_not_valid_go_read":branch(0xFFB318,0xFFB32A,0x8B),
        "only_region_zero_cache":branch(0xFFB31C,0xFFB32A,0x8B),
        "cache_hit_leaves_without_read":branch(0xFFB326,0xFFB372,0xA),
        "compare_error_checked":branch(0xFFB6BC,0xFFB6C2,0x8B),
        "reject_zero_comparison":branch(0xFFB6C6,0xFFB6CC,0x8B),
        "header_read_error_branch":branch(0x10125A8,0x10125B4,0x89),
        "caller_reads_catalogue":branch(0x101A9A6,0x101AF4C,0xB),
    }
    insn(0x1016248,0x000B) # actual legacy leaf: rts
    insn(0x101624A,0xE000) # return zero in delay slot, no file read
    insn(0xFFB5AC,0x2432) # mov.l r3,@r4 in the conditional branch delay slot
    insn(0xFFB5B0,0xE000) # immediate zero on already-referenced return
    insn(0xFFB328,0xE000) # immediate zero on cache-hit return
    insn(0x10125A0,0xE75E) # 94-byte header read
    insn(0x101AF82,0xEB72) # 114-byte physical catalogue start
    return {"reference_literals":literals,"branch_edges":branches,"cold_header_bytes":94,
            "catalogue_offset":114,"refcount_store_delay_slot":hex(0xFFB5AC),
            "reference_counter_may_increment_before_activation":True,
            "header_getter_can_return_cached_success_without_io":True}


def run(modules, vm_file):
    pin(vm_file,VM_SHA)
    spec=importlib.util.spec_from_file_location("genesis_pinned_vm",vm_file)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mapped={}
    for name,idx,addr,extent,p in SECTIONS:
        b=pin(modules/name/("section_%d.bin" % idx),p)
        need(extent is None or len(b)<=extent,"bad O32 extent")
        mapped[addr]=b if extent is None else b.ljust(extent,b"\0")
    code=mapped.pop(NAV)
    edges=static(code)

    class Cold(mod.VM):
        def read(self,address,size):
            for base,b in mapped.items():
                if base<=address<=base+len(b)-size:
                    return bytes(self.mem.get(address+i,b[address-base+i]) for i in range(size))
            return super().read(address,size)

    cases={}
    for label,a,b,want,steps in (
        ("activation_wrapper",0xFFB564,0xFFB702,1,22),
        ("region_zero_header_getter",0xFFB304,0xFFB37C,0,19),
    ):
        v=Cold(code)
        v.base=NAV
        watch=[]
        need(v.read(REFS,4)==bytes(4),"not pristine section")
        try:
            v.run(b"",entry=a,allowed=(a,b),
                  allowed_extra=((0x101213C,0x101217A),(0xFFC688,0xFFC68E),(0x1FA1000,0x1FE0FFF)),
                  abi={"r4":0,"r5":mod.OUT},budget=140,output_size=96,
                  watch=((REFS,REFS+4,"activation reference counter"),),observer=watch.append)
        except ValueError as err:
            need(str(err)=="unmapped operand 00005808/4 at 00ffc68a", "unexpected cold stop: "+str(err))
        else:
            raise ValueError("unexpected completed cold return")
        n=int.from_bytes(v.read(REFS,4),"little")
        writes=[{"pc":e["pc"],"value":e["value"]} for e in watch if e["kind"]=="WRITE"]
        need(n==want and v.steps==steps and len(writes)==want,"cold counter result differs")
        cases[label]={"entry":hex(a),"stopped_pc":hex(v.pc),"missing_word":"0x5808",
                      "steps":v.steps,"counter_before":0,"counter_after":n,"counter_writes":writes,
                      "completed_return":False,"live_resource_read":False}
    def cold():
        v=Cold(code)
        v.base=NAV
        return v

    z=cold()
    actual_name=z.read(0x10BFD7C,9)
    need(actual_name==b"zone.cfg\0","unexpected stock ZONE basename")
    legacy=z.read(0x10BD688,9)
    need(legacy==b"dbfm.cfg\0","unexpected legacy basename")
    z.run(b"",entry=0x1016248,allowed=(0x1016248,0x101624A),abi={"r4":0x10BD688},
          budget=5,output_size=0)
    need(z.regs()["r0"]==0 and z.steps==2,"legacy leaf result differs")
    cases["legacy_dbfm_stub"]={"entry":"0x1016248","stock_literal":"dbfm.cfg","steps":z.steps,
                              "result":0,"live_resource_read":False}

    # Full entry before fopen, and a separate caller ABI run of its open leaf.
    valid=(NAV,NAV+len(code)-2)
    core=((0x1FA1000,0x1FE0FFF),)
    z=cold()
    try:
        z.run(b"",entry=0x1015E28,allowed=valid,allowed_extra=core,abi={"r4":0},
              budget=12000,output_size=0)
    except ValueError as err:
        need(str(err)=="unmapped operand 00005808/4 at 00ffc68a","unexpected zone initializer boundary")
    else:
        raise ValueError("unexpected zone initializer success")
    need(z.steps==3112,"unexpected zone initializer step count")
    cases["actual_zone_initializer"]={"entry":"0x1015e28","stopped_pc":"0xffc68a","steps":z.steps,
                                     "missing_word":"0x5808","live_resource_read":False}

    kw=dict(entry=0x1054EC0,allowed=valid,allowed_extra=core,
            abi={"r4":0x10BFD7C},budget=12000,output_size=0,
            setup=lambda m:m.put(mod.STACK-0x2000,bytes(0x1F00)))
    z=cold()
    z.run(b"",stop_at=0x1054EFC,**kw)
    regs=z.regs()
    # At the pre-JSR cut R4 receives SP addition in the real call delay slot.
    path=z.read(regs["r15"]+regs["r4"],19).split(b"\0",1)[0].decode("ascii")
    mode=z.read(regs["r5"],3).split(b"\0",1)[0].decode("ascii")
    need(path==r"\CDROM\db\zone.cfg" and mode=="rb" and regs["r1"]==0x1FC09E0 and z.steps==439,
         "authentic ZONE path work differs")
    pre_calls=z.steps
    z=cold()
    try:
        z.run(b"",**kw)
    except ValueError as err:
        need(str(err)=="unmapped operand 00005808/4 at 01fa9a04","unexpected fopen boundary")
    else:
        raise ValueError("unexpected fopen completion")
    need(z.steps==531,"unexpected full open leaf step count")
    cases["actual_zone_fopen"]={"entry":"0x1054ec0","stock_path":path,"mode":mode,"fopen":"0x1fc09e0",
       "pre_call_pc":"0x1054efc","pre_call_steps":pre_calls,"stopped_pc":hex(z.pc),
       "missing_word":"0x5808","steps":z.steps,"returned_FILE":False,"live_resource_read":False}
    return {"schema":"omega-genesis-registration-cut-v1","static":edges,"cold_controls":cases,
            "no_hook":True,"stock_registration_completed":False,"release":"NO_GO"}


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for field in ("modules","vm_file"):
        p.add_argument(field,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.modules,a.vm_file),sort_keys=True,indent=2))
