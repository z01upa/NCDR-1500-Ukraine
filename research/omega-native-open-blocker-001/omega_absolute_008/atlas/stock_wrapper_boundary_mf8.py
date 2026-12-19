"""Read the first real cold polygon wrapper dependency on an original FEA control."""
from argparse import ArgumentParser
import json
from pathlib import Path
import struct
import sys

from stock_fea_polygon_mf8 import (BASE, ISO_FEA, OBJXY, PINS, ROUTE, SPECS, TREE, View, digest,
                                   hx, need, stock_shape_class)

def run(repo,modules,bnl):
    h=repo/TREE
    for name,pin in PINS.items():
        need(hx((h/name).read_bytes())==pin,"incorrect fixed Atlas helper")
    sys.path.insert(0,str(h/'omega_absolute_005'))
    from atlas_fea_paths_mf5 import load, stop_before_allocation, stock_xy
    m3,_,from_iso,cells,raw_records,fea,as_reader,iso_pins=load(repo)
    orig=from_iso('7184',bnl)
    need(hx(orig)==ISO_FEA,"wrong original FEA")
    _,cell,typ,want=SPECS[0]
    _,a,z,q,n=next(c for c in cells(orig,fea(as_reader(orig),len(orig))['levels'][0]) if c[0]==cell)
    need(n==1 and q[0]==typ and hx(q)==want and orig[a:z]==q,"not the exact raw cell and record")
    v,_=m3.runtime(repo,modules)
    header,off,_=stop_before_allocation(v,q,1)
    world,_=stock_xy(v,q[off:],struct.unpack_from('<I',header,4)[0],header)
    view=View(world)
    pix,_=view.vertices(v,world)
    proof=stock_shape_class(v,header,view,pix)
    need(proof['wrapper_entry']=="0x1078180",'wrong original dispatcher wrapper')
    material=b''.join(struct.pack('<2i',*p) for p in pix)
    seen=[]
    class Witness(type(v)):
        def read(q,a,n):
            b=super().read(a,n)
            if 0x10d8e0c<=a<0x10d8e18 and n==4:
                seen.append((hex(q.pc),hex(a),blob(b)))
            return b
    def blob(b):
        return hex(int.from_bytes(b,'little'))
    cold=Witness(v.rom)
    cold.base=v.base
    needs_before='unmapped operand 00000000/4 at 0104a526'
    try:
        cold.run(b'',entry=0x1078180,allowed=ROUTE[0],allowed_extra=ROUTE[1:],
                 abi=dict(r4=OBJXY,r5=len(pix),r6=0),setup=lambda w:w.put(OBJXY,material),
                 output_size=0,budget=10000)
    except ValueError as err:
        need(str(err)==needs_before and cold.steps==175 and cold.regs()['r8']==0,
             f"different cold boundary: {err}")
    else:
        raise ValueError("cold polygon unexpectedly reached completion")
    need(seen==[('0x10781ce','0x10d8e0c','0x0')],"unexpected graphics-context dependence")
    need(cold.read(OBJXY,len(material))==material,"coordinates modified by blocked wrapper")
    return dict(schema="mf8-stock-original-polygon-cold-wrapper-v1",base_commit=BASE,kind=typ,
                iso_sha256=iso_pins['7184'],fea_sha256=ISO_FEA,record_sha256=want,
                actual_xy_sha256=digest(pix),stock_wrapper_executed_through_first_dependency=True,
                wrapper_entry="0x1078180",first_fault_pc="0x104a526",
                fault=needs_before,steps=cold.steps,observed_zero_graphics_object_at="0x10d8e0c",
                temporary_palette_style_argument=0,did_not_reach_context_vtable_call="0x104a52c",
                did_not_reach_surface_dispatch="0x10781ea",actual_xy_unchanged=True,
                remaining_dependency="initialized object from slot 0x10d8e0c then genuine polygon surface slot +0x20",
                no_fake_graphics_object=True, actual_atlas_frame=False, physical_device=False,
                release="BLOCKER 001 / NO_GO")

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for k in ('repo','modules','bnl'):
        p.add_argument(k,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True))
