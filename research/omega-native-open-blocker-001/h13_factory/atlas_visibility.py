"""Correct finest-level author mask; optionally exercise coarse Atlas branches."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

from cell_open import ROW, ROM_TEXT, audit, unpack_cell
from map_open import as_reader, native_scale_keys, need, profile, scale_overlay
from replay_selector import public_vm

DATA_SHA = "f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3"
MASK_OFFSET = 0x10d9b94 - 0x10d7000
LAYERS = (0,0,0,0,1,1,1,2,2,3,3,3,3)


def stock_masks(raw):
    need(hashlib.sha256(raw).hexdigest()==DATA_SHA, "wrong NavigationRem data")
    table = tuple(raw[MASK_OFFSET:MASK_OFFSET+13])
    need(all(x and x & (x-1)==0 for x in table), "not single-bit slots")
    return table


def relabel(plain, count, before, after):
    """H6 authored unlabeled type-20 road records only, no inferred OEM mask policy."""
    buf=bytearray(plain)
    p=0
    for _ in range(count):
        need(p+18<=len(buf) and buf[p]==20 and buf[p+16]==before and buf[p+17]==0,
             "unexpected authored record type, mask, or label")
        vertices,=struct.unpack_from(">i",buf,p+4)
        need(vertices>=2,"unexpected authored road point count")
        buf[p+16]=after
        p+=22+4*vertices
    need(p==len(buf),"unexpected authored record layout")
    return bytes(buf)


def update_layers(data, masks, emit_cells, Cell, *, include_coarse=False):
    # Call only with the already-scale-corrected, intentionally disabled H13 profile.
    need(data[:88] == bytes(88) and struct.unpack_from(">I",data,88)[0]==4,
         "not disabled H13 FEA")
    audit(as_reader(data),len(data))
    out=bytearray(data[:404])
    counts=[]
    for l in range(4):
        d=100+76*l
        nx,ny=struct.unpack_from(">II",data,d+24)
        start,=struct.unpack_from(">I",data,d+72)
        table=tuple(ROW.iter_unpack(data[start:start+10*(nx*ny+1)]))
        new_mask=0
        for lev,flag in zip(LAYERS,masks,strict=True):
            if lev==l and (l==0 or include_coarse or flag==1):
                new_mask |= flag
        need(new_mask&1==1,"first-slot eligibility regressed")
        changed=[]
        nonempty=0
        for (a,n,c),(z,_,_) in zip(table,table[1:]):
            if n:
                nonempty+=c
                plain=unpack_cell(data[a:z],n)
                edited=relabel(plain,c,1,new_mask)
                need(relabel(edited,c,new_mask,1)==plain,"non-mask byte changed")
                changed.append(Cell(edited,c))
            else:
                changed.append(Cell(b"",0))
        base=len(out)
        struct.pack_into(">I",out,d+72,base)
        directory,payload=emit_cells(changed,base+10*(nx*ny+1))
        need(len(directory)==10*nx*ny+4,"unexpected producer row length")
        out.extend(directory)
        out.extend(bytes(6))
        out.extend(payload)
        counts.append(nonempty)
    # Recompute the physical maximum from final serialized offsets, not zlib input.
    maxima=[]
    for l in range(4):
        d=100+76*l
        nx,ny=struct.unpack_from(">II",out,d+24)
        start,=struct.unpack_from(">I",out,d+72)
        rows=list(ROW.iter_unpack(out[start:start+10*(nx*ny+1)]))
        maxima.extend((n,b-a) for (a,n,_),(b,_,_) in zip(rows,rows[1:]))
    struct.pack_into(">II",out,92,max(n for n,_ in maxima),max(p for _,p in maxima))
    audit(as_reader(out),len(out))
    return bytes(out),counts


def readback(old, revised, layer_masks):
    # Independent iteration: derive each old/new logical span from the actual
    # serialized directory; verify geometry, cell boundaries and counts.
    for l,new_mask in enumerate(layer_masks):
        d=100+76*l
        nx,ny=struct.unpack_from(">II",old,d+24)
        first_old,=struct.unpack_from(">I",old,d+72)
        first_new,=struct.unpack_from(">I",revised,d+72)
        for i in range(nx*ny):
            a,n,c,b=struct.unpack_from(">IIHI",old,first_old+10*i)
            A,N,C,B=struct.unpack_from(">IIHI",revised,first_new+10*i)
            need((n,c)==(N,C),"readback count/length mismatch")
            if not n:
                need(a==b and A==B,"readback empty span mismatch")
                continue
            src=unpack_cell(old[a:b],n)
            dst=unpack_cell(revised[A:B],N)
            need(relabel(dst,C,new_mask,1)==src,"geometry changed after serialization")

def mask_branch(vm_class, code):
    need(hashlib.sha256(code).hexdigest()==ROM_TEXT,"wrong NavigationRem text")
    sp=0x12001000
    class Native(vm_class):
        def read(self,a,n):
            base=0xfd1000
            if base<=a<=base+len(code)-n:
                return code[a-base:a-base+n]
            return super().read(a,n)
    vm=Native(code)
    def eligible(row_mask,slot_mask):
        # Both conditional destinations are real ROM addresses. The VM is allowed
        # only up to the accepting edge; a rejected edge may only hit its stop.
        for yes in (True,False):
            try:
                vm.run(b"",entry=0x1013678,allowed=(0x1013678,0x1013682),
                       stop_at=0x1013684 if yes else 0x1013706,
                       abi={"r10":slot_mask},setup=lambda m:m.put(sp+0x13,bytes([row_mask])),
                       budget=10)
            except ValueError as e:
                if str(e) not in ("external control transfer 01013706","external control transfer 01013684"):
                    raise
            else:
                return yes
        raise ValueError("neither native branch reached")
    return eligible


def load_module(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec)
    import sys
    sys.modules[name]=mod
    spec.loader.exec_module(mod)
    return mod


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("rom","navigation-data","navigation-text","vm","cell-writer"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--profile",action="append",required=True)
    p.add_argument("--experimental-coarse-slots",action="store_true",
                   help="exercise coarse branch coverage only; not established OEM geometry policy")
    p.add_argument("--write-lab-directory",type=Path,help="optional existing directory for disabled FEALAB only")
    a=p.parse_args()
    keys=native_scale_keys(a.rom.read_bytes())
    masks=stock_masks(a.navigation_data.read_bytes())
    vm=public_vm(a.vm)
    evaluate=mask_branch(vm,a.navigation_text.read_bytes())
    need(hashlib.sha256(a.cell_writer.read_bytes()).hexdigest()==
         "8d10b450be07bc9748020e86198fe808b6255be606791c4ddc1ff10c4cef227d",
         "wrong reviewed cell writer")
    writer=load_module(a.cell_writer,"reviewed_cell_writer")
    reports={}
    for item in a.profile:
        k,path=item.split("=",1)
        _,data=profile(k,Path(path))
        scaled=scale_overlay(data,keys)
        def build():
            return update_layers(scaled,masks,writer.emit_cells,writer.Cell,
                                 include_coarse=a.experimental_coarse_slots)
        result,counts=build()
        clone,check=build()
        need(clone==result and check==counts,"nondeterministic independent rebuild")
        by_layer=[0]*4
        for l,m in zip(LAYERS,masks):
            if l==0 or a.experimental_coarse_slots or m==1:
                by_layer[l]|=m
        readback(scaled,result,by_layer)
        if a.write_lab_directory is not None:
            with (a.write_lab_directory/(k+(".EXPERIMENTAL-ALL" if a.experimental_coarse_slots else ".FINEST")+"-VISIBILITY.NON_DRIVABLE.fealab")).open("xb") as f:
                f.write(result)
        prior=[evaluate(1,m) for m in masks]
        now=[evaluate(by_layer[l],m) for l,m in zip(LAYERS,masks)]
        need(prior.count(True)==4 and now.count(True)==(13 if a.experimental_coarse_slots else 7),
             "unexpected native branch outcome")
        reports[k]={"records_by_layer":counts,"before":prior,"after":now,
                    "sha256":hashlib.sha256(result).hexdigest(),"size":len(result)}
    print(json.dumps({"release":"NO_GO","native_frame":False,
          "boundary":"stock per-record mask branch, not rendering or original authoring policy",
          "mode":"experimental_all_slots" if a.experimental_coarse_slots else "finest_only",
          "slot_masks":masks,"profiles":reports},indent=2,sort_keys=True))


if __name__=="__main__":
    main()
