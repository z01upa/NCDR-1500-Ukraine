"""Stock CommonData storage leaves with original, native-produced Delft points.

The completed calls are caller-owned scalar storage/index operations only.
Real cold construction is observed separately and stops, unmodified, before it
returns a CoLocation. The storage tests are not a substitute for that object.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import platform
import struct
import sys

from native_junction import BASE, HELPERS, TREE, hs, need, p32, w32

MORE = {
    "map_factory_003/native_street_chain.py": "cec7969009a752a79c6a7bdc293b3b6f3bc4f3be1fe9e0c06cb1e36bf908c63f",
    "h24_process/INTERNAL-GEOMETRY.json": "c26efe7b5c66edff453c55925f3ace3a73ca2a1f1ecec4d1cd95964ccccd5aa8",
}
EXTRA = (
    ("CommonData.dll",0,0x15a1000,30488,"a74e6c9c9c39b11e10bb51f15516726592f23f5d09a59a287bc4185c079e4ec7"),
    ("CommonData.dll",1,0x15a9000,17244,"16c34809fe16074b0e6e76be1d45fa78fc17ab8f0fce97f8f3371f1a4ee76a1e"),
    ("CommonData.dll",2,0x15ae000,1173,"6c013092e60e789b61f48b76bedd5ea6baf95f04ccbb67105029d5f8a75f3794"),
    ("MemMgr.dll",0,0x1261000,13600,"89bd3b076d38dc4d3f2d7dc2257a42f996829c84ba7dba0394415144ecb757dd"),
    ("MemMgr.dll",1,0x1265000,10785,"89244007515cfba49d50a007c2abd1a344573cb4d691b232c6340384db843e86"),
    ("MemMgr.dll",2,0x1268000,1884,"8f11b78fad3a36316cb5657a8a90eb4d9a940d671599a2102a8662c4ada05e9d"),
    ("coredll.dll",0,0x1fa1000,259545,"9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f"),
    ("coredll.dll",1,0x1fe1000,420,"9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd"),
    ("coredll.dll",2,0x1fe2000,8280,"eca6e42cb69ab3705874b6d84bcef949c0fb739e54f8e0529492d49332e4c465"),
)


def lab(mod, vm_module):
    blocks = []
    for name, idx, addr, extent, pin in EXTRA:
        raw = (mod/name/f"section_{idx}.bin").read_bytes()
        need(hs(raw)==pin and len(raw)<=extent,"wrong executable section")
        blocks.append((addr,raw.ljust(extent,b"\0")))
    L = vm_module
    class Bound(L.VM):
        def read(self,a,n):
            for lo,raw in blocks:
                if lo<=a<=lo+len(raw)-n:
                    b=bytes(self.mem.get(x,raw[x-lo]) for x in range(a,a+n))
                    self.reads.append(dict(addr=a,size=n,value=int.from_bytes(b,'little')))
                    return b
            return super().read(a,n)
    def make():
        v=Bound(blocks[0][1])
        v.base=blocks[0][0]
        return v
    return make


def cold_constructor(make, L):
    v = make()
    log = []
    def setup(q):
        q.put(L.STACK-0x2000,bytes(0x2000))
        q.put(L.OUT,b"\xa5"*36)
    failure = None
    try:
        v.run(b"", entry=0x15a41c4, allowed=(0x15a1000,0x15a86ff),
          allowed_extra=((0x1261000,0x126451f),(0x1fa1000,0x1fe0fff)),
          abi={"r4":L.OUT},setup=setup,output_size=36,budget=4000,
          watch=((L.OUT,L.OUT+36,"constructor storage"), (0x15a41d6,0x15a41d8,"actual allocation JSR"),
                 (L.STACK-0x2000,L.STACK+0x40,"stock call evidence")),
          observer=log.append)
    except ValueError as exc:
        failure = str(exc)
    need(failure=="unmapped operand 00005808/4 at 01fa9a04","cold result: " + str(failure))
    need(v.read(L.OUT,36)==bytes(4)+b"\xa5"*32,"constructor crossed allocation boundary")
    req=[e for e in log if e["pc"]=="0x015A41D6" and e["next_pc"]=="0x015A7ED0"]
    need(req and req[0]["registers_after"]["r4"]==388,
         "actual stock allocation request differs")
    return dict(observed_request_size_bytes=388, observed_allocator_thunk="0x015a7ed0",
                stop=failure, native_iterations=v.steps,
                got_returned_allocation=False, real_colocation_created=False)


def transfer(make, L, xyz, db, ordinal_delta=0):
    # Re-enter only the data stores after the object accessor. This is a raw
    # test-owned byte window, not a substitute CoLocation pointer or result.
    s = make(); body = L.NODE; poison = b"\xa5"*176
    def init(q):
        q.put(body,poison)
        q.put(L.STACK+0x20,xyz)
    _,_ = s.run(b"",entry=0x15a4516,allowed=(0x15a4516,0x15a4526),
                abi={"r0":body},setup=init,output_size=0,stop_at=0x15a4528)
    blob=s.read(body,len(poison))
    need(blob==poison[:0x94]+xyz+poison[0xa0:],"native SetPosition data writes changed bounds")
    v=make()
    q,_=v.run(blob,entry=0x15a42f6,allowed=(0x15a42f6,0x15a4308),
            abi={"r0":body,"r8":L.OUT},output_size=12,stop_at=0x15a430a)
    need(q==xyz,"native GetPosition did not return three stored words")
    # Independently exercise the two actual CArray word operations called by
    # the DB-representation setters/getters, on caller-supplied storage only.
    arr=L.NODE
    data=L.NODE+0x400
    rows=b"\x97"*56
    real_count=len(rows)//4
    stores=[]
    for i, word in db:
        i += ordinal_delta
        need(0 <= i < real_count,"outside local ABI control slot")
        w=make()
        descriptor=struct.pack("<5I",0,data,real_count,real_count,0)
        def init_db(a):
            a.put(arr,descriptor)
            a.put(data-16,b"\x93"*16+rows+b"\x93"*16)
        w.run(b"",entry=0x15a48dc,allowed=(0x15a48dc,0x15a491c),
              abi={"r4":arr,"r5":i,"r6":word},setup=init_db,output_size=0)
        expect=rows[:4*i]+p32(word)+rows[4*i+4:]
        need(w.read(data-16,len(rows)+32)==b"\x93"*16+expect+b"\x93"*16
             and w.read(arr,20)==descriptor, "array store rewrote unrelated identity/state")
        rows=expect
        r=make()
        r.run(b"",entry=0x15a48a0,allowed=(0x15a48a0,0x15a48ce),
              abi={"r4":arr,"r5":i},setup=init_db,output_size=0)
        need(r.regs()["r0"]==word, "native index read doesn't match")
        stores.append(dict(slot=i,word_sha256=hs(p32(word)),store_steps=w.steps,read_steps=r.steps))
    return dict(position_sha256=hs(blob[0x94:0xa0]), native_get_roundtrip_sha256=hs(q),
                stock_store_steps=s.steps,stock_get_steps=v.steps,
                words=stores,db_value_window_sha256=hs(rows[44:56]),
                untouched_prefix_sha256=hs(rows[:44]),
                no_db_identity_populated=(rows[:44]==b"\x97"*44),
                full_public_setter_or_getter=False)


def witness(repo, modules, iso):
    st = repo / TREE
    for rel,pin in {**HELPERS,**MORE}.items():
        need(hs((st/rel).read_bytes())==pin,"wrong pin: "+rel)
    for d in ("one_road","genesis_001","map_factory_001","map_factory_003"):
        sys.path.insert(0,str(st/d))
    from s5_common import sources, disc_member, MEDIA
    import s4_field_291 as L
    from native_street_chain import lab as streetlab
    read = sources(st,repo/"research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py",
                   st/"genesis_003/map_factory_length.py")
    mp0=disc_member(iso,"BNL",read)
    ref=json.loads((st/"h24_process/INTERNAL-GEOMETRY.json").read_bytes())
    _,(h,_,g,_) = streetlab(repo,modules)
    make=lab(modules,L)
    observations = []
    # Re-use exact independently observed earlier native address selection
    # offsets, rerun stock interpolation and the slot writes for the new
    # CommonData experiments; do not re-run an entire address pipeline.
    works = [c for c in ref["cases"] if c["edge"] in (18,27,79)]
    need(len(works)==3,"wrong genuine address witnesses")
    raw=h.parcel(mp0,5527)
    norm=g["norm"](raw)
    for c in works:
        line,_=g["vertices"](norm,c["edge"],2+c["interior_vertices"])
        need(hs(line)==c["geometry_sha256"],"native shape row differs from original H24 witness")
        chords=g["chords"](line)
        need(chords==c["chord_words"],"native chord inputs differ")
        j,_, prior,pair,_=g["choose"](line,chords,c["offset"],False)
        need(j==c["chord_index"] and prior==c["prior_distance"],"native H24 chord selection altered")
        point,_=g["native_wrapper_tail"](pair,prior,c["offset"])
        need(hs(point[:10])==c["xy_sha256"],"native original interpolation did not replay")
        g["slot"](point,0)
        saved=g["actual_previous_slot_state"]
        want=saved[0x7f0:0x7fc]
        words=struct.unpack("<3I",want)
        _, v = g["run"](saved,0xfef8b8,0xfef8e0,{"r11":L.NODE,"r14":L.OUT},0,
                    stop=0xfef8e2,allowed_extra=((0xff4b84,0xff4ba6),(0xff4ba8,0xff4bcc),(0xff4bd0,0xff4bf4)))
        regs=v.regs()
        xp=tuple(regs[k] for k in ("r5","r6","r7"))
        need(xp==words and regs["r2"]==0x15a44fc,"actual CommonData position handoff")
        pairs=[]
        cuts=((0xfef9d0,0xfef9e4,0xff4b84,0xff4ba6,"r1"),
              (0xfef9e8,0xfef9fc,0xff4ba8,0xff4bcc,"r2"),
              (0xfefa00,0xfefa14,0xff4bd0,0xff4bf4,"r3"))
        _, t = g["run"](saved,0xfef982,0xfef990,{"r12":0,"r11":L.NODE,"r14":L.OUT},
                                   0,stop=0xff4b18)
        group=t.regs()["r10"]
        for a,stop,gl,gh,target in cuts:
            _, q=g["run"](saved,a,stop-2,{"r11":L.NODE,"r12":0,"r14":L.OUT,"r10":group},
                          0,stop=stop,allowed_extra=((gl,gh),))
            o=q.regs()
            need(o[target]==0x15a4660,"actual CommonData index handoff")
            pairs.append((o["r5"],o["r6"]))
        need(pairs==list(zip((11,12,13),words)),"wrong explicit DB coordinate slots")
        result=transfer(make,L,struct.pack("<3I",*xp),pairs)
        need(hs(want)==result["position_sha256"]==result["db_value_window_sha256"],
             "stock-produced source point did not roundtrip")
        observations.append(dict(s5=c["edge"],delft_parcel=5527,source_geometry_sha256=hs(line),
                                 native_handoff_sha256=hs(want),result=result))
    need(len({a["native_handoff_sha256"] for a in observations})==3,"independent points collapsed")
    # Negative: official array bounds take the real diagnostic or growth
    # branch; do not inject a result from either unavailable service.
    failures=[]
    for entry, finale, caller, index, label in (
        (0x15a48a0,0x15a48bc,0x15a7f48,14,"read_past_count"),
        (0x15a48dc,0x15a48f6,0x15a7f48,-1,"write_negative_index"),
        (0x15a48dc,0x15a4908,0x15a46f8,14,"write_requires_growth"),
    ):
        vm=make()
        vm.run(b"",entry=entry,allowed=(entry,finale),abi={"r4":L.NODE,"r5":index&0xffffffff,"r6":0},
            stop_at=finale,setup=lambda t:t.put(L.NODE,struct.pack("<5I",0,L.NODE+0x400,14,14,0)),output_size=0)
        need(vm.regs()["r0"]==caller,"did not reach true vector diagnostic/growth")
        failures.append(dict(label=label,index=index,stock_boundary=f"0x{finale:08x}",
                             target=f"0x{caller:08x}",stock_iters=vm.steps,
                             returned_or_performed_write=False))
    return dict(schema="mf005-original-colocation-storage-v1",base_commit=BASE,release="NO_GO",
            independent_media_sha256=MEDIA["BNL"][0],original_MP0_sha256=hs(mp0),cold_constructor=cold_constructor(make,L),
            same_stock_geometry_to_internal_position_storage=observations,out_of_domain_controls=failures,
            scope="host acquisition/fixed-ABI stock sub-slices; primitive storage, not live CoLocation",
            active_db_identity_injected=False,real_colocation_object=False,live_provider=False,
            set_destination=False,stock_route=False,systems_substituted=False)


if __name__ == "__main__":
    import pypcode
    if sys.flags.optimize or pypcode.__version__ != "3.3.3" or platform.python_version_tuple()[:2] != ("3","12"):
        raise SystemExit("Use Python 3.12 and PyPcode 3.3.3 without -O")
    p=ArgumentParser(description=__doc__)
    for k in ("repo","modules","iso"):
        p.add_argument(k,type=Path)
    print(json.dumps(witness(**vars(p.parse_args())),sort_keys=True,indent=2))
