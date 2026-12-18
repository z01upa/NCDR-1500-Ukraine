"""Audit thirteen indices on actual FEA cells, with independent stock subroutine boundaries."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from author_policy import decide
from atlas_visibility import load_module, mask_branch, stock_masks, update_layers
from cell_open import unpack_cell
from grid_contract import Grid, mapped_runtime, stock_replay
from map_open import as_reader, fea, native_scale_keys, need, profile, scale_overlay
from native_points import decode_native, independent
from replay_selector import pinned, public_vm
from taxonomy import cells, from_iso, raw_records

WRITER="8d10b450be07bc9748020e86198fe808b6255be606791c4ddc1ff10c4cef227d"
EXPECTED=(0,0,0,0,1,1,1,2,2,3,3,3,3)
POINT=0x17000000
DESCRIPTOR=0x17100000
HEADER=0x11000000


def load_stock(mods,vm_source):
    vm=mapped_runtime(mods,vm_source)
    vm.run(b"",entry=0x100ac2c,allowed=(0x100ac2c,0x100ac98),abi={"r4":0})
    globals_=vm.mem.copy()
    def selects(stock,idx):
        n,=struct.unpack_from(">I",stock,88)
        decoded=struct.pack(f"<{19*n}I",*struct.unpack_from(f">{19*n}I",stock,100))
        def init(m):
            m.mem.update(globals_)
            m.put(0x1137200,struct.pack("<I",DESCRIPTOR))
            m.put(0x11371f8,struct.pack("<I",n))
            m.put(DESCRIPTOR,decoded)
        vm.run(b"",entry=0x1016f80,
               allowed=(0x1016f80,0x1017014),
               allowed_extra=((0x10178dc,0x10178f8),
                              (0xff8910,0xff8914),(0x1fbf638,0x1fbf886)),
               abi={"r4":idx},setup=init,budget=5000)
        return vm.regs()["r0"]
    def text_points(p,n):
        need(len(p)==8*n,"bad absolute geometry span")
        def init(m):
            m.put(HEADER+4,struct.pack("<I",n))
        vm.run(p,entry=0x10136aa,stop_at=0x1013704,
               allowed=(0x10136aa,0x10136fc),
               abi={"r8":HEADER,"r9":0x10000000,"r5":POINT},setup=init,budget=5000)
        return tuple(struct.iter_unpack("<ii",vm.read(POINT,8*n)))
    return selects,text_points


def select_cell(blob,level,desc,controls):
    if controls:
        i,target=controls[level]
        a,n,c,b=struct.unpack_from(">IIHI",blob,desc["directory_offset"]+10*i)
        plain=unpack_cell(blob[a:b],n)
        row=list(raw_records(plain,c))[target]
    else:
        for i,a,b,plain,c in cells(blob,desc):
            row=next(raw_records(plain,c))
            if row[0]==20:
                break
        else:
            raise ValueError("no authored type20 cell")
    g=Grid(*desc["bounds"],*desc["pitch"],*desc["grid"]).validate()
    y,x=divmod(i,g.nx)
    X=min(g.x+g.dx*x+g.dx//2,g.X)
    Y=min(g.y+g.dy*y+g.dy//2,g.Y)
    need(g.owner(X,Y)==i,"witness outside descriptor")
    return g,(X,Y,X,Y),i,a,b,plain,row


def exercise(blob,masks,selector,snap,mask_probe,delta,absolute,*,controls=None):
    desc=fea(as_reader(blob),len(blob))["levels"]
    picks=[select_cell(blob,l,d,controls) for l,d in enumerate(desc)]
    results=[]
    for i,display_mask in enumerate(masks):
        level=selector(blob,i)
        need(level==EXPECTED[i],"stock selector mismatch")
        g,view,cell,a,b,plain,r=picks[level]
        q=g.clamp(view)
        need(snap(g,view,q)==(True,g.snap(q)) and g.cells(view)==(cell,),"not same cell")
        kind,flags,sub,n,x,y,mask,start,s,end=r
        admitted=mask_probe(mask,display_mask)
        need(admitted==bool(mask&display_mask),"stock mask differs")
        if admitted:
            p=plain[s:end]
            if kind==195:
                need(absolute(p,n)==tuple(struct.iter_unpack(">ii",p)),"absolute point mismatch")
            else:
                need(delta(p,n)==independent(p,n),"delta geometry mismatch")
        results.append({"ui_index":i,"selected_level":level,"cell":cell,"kind":kind,
                        "record_mask":mask,"slot_mask":display_mask,"stored_bytes":b-a,
                        "logical_bytes":len(plain),"host_decode":True,
                        "point_decoder":("passed" if admitted else "not_run_mask_skipped"),
                        "points":n,"native_graphics_handoff":False,
                        **({"road_authoring":decide(kind,mask,level,"road_line").reason}
                           if controls is None else {})})
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("modules","rom","vm","cell-writer","benelux"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--profile",action="append",required=True)
    a=p.parse_args()
    mods=a.modules
    text=pinned(mods,"NavigationRem.dll",0,"91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9")
    data=pinned(mods,"NavigationRem.dll",2,"f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3")
    source=public_vm(a.vm)
    masks=stock_masks(data)
    selector,absolute=load_stock(mods,a.vm)
    snap=stock_replay(mods,a.vm)
    delta=decode_native(source,text)
    filter_=mask_branch(source,text)
    opts=(masks,selector,snap,filter_,delta,absolute)
    need(sha256(a.cell_writer.read_bytes()).hexdigest()==WRITER,"wrong cell writer")
    writer=load_module(a.cell_writer,"pinned_cell_writer")
    keys=native_scale_keys(a.rom.read_bytes())
    result={"7184":exercise(from_iso("7184",a.benelux),*opts,
                              controls=((108725,38),(11153,1),(435,8),(23,6)))}
    for item in a.profile:
        k,name=item.split("=",1)
        _,blob=profile(k,Path(name))
        scaled=scale_overlay(blob,keys)
        lab,_=update_layers(scaled,masks,writer.emit_cells,writer.Cell)
        result[k]=exercise(lab,*opts)
    print(json.dumps({"release":"NO_GO","reports":result,
                      "stock_io_or_inflate_succeeded":False,"native_frame":False,
                      "boundary":"stock select, grid snap, mask branch and point arithmetic; host ISO and cell I/O"},
                     indent=2,sort_keys=True))


if __name__=="__main__":
    main()
