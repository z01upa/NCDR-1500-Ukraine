"""Additional exact Siemens DDI ordinary operation: 16bit rectangular fill."""
from argparse import ArgumentParser
from dataclasses import replace
from pathlib import Path
import struct

from stock_ddi_pixels_mf7 import (
    MODULES,VM_PIN,P,PIXELS,DDI_PICK,GENERIC_UNCALLED,canonical,fixtures,need,note,runtime,stage,
)

LEAF=(0x96ED0C,0x96ED6C)
ROP_BLACK=0
ROP_WHITE=0xFFFF
ROP_COLOR=0xF0F0


def execute(vm,tool,sc):
    sc.bounds()
    before=sc.plane
    statuses=[]
    vm.permitted=None
    def prepare(v):
        stage(v,sc)
        v.permitted=((P,P+4),(P+0x20,P+0x24),(tool.STACK-0x100,tool.STACK+0x40))
    vm.run(b"",entry=DDI_PICK[0],allowed=DDI_PICK,abi={"r4":P},
           setup=prepare,output_size=0,budget=150,
           watch=((P+32,P+36,"stock brush select"),),
           observer=lambda x:statuses.append(x["value"]) if x["kind"]=="WRITE" else None)
    pc,pick=struct.unpack("<I",vm.read(P,4))[0],vm.steps
    need(vm.read(PIXELS,len(before))==before,"stock fill selector wrote data")
    if sc.mode!=4 or sc.color==0xFFFFFFFF and sc.rop==ROP_COLOR:
        need(pc==GENERIC_UNCALLED,"unsupported fill setup accepted")
        return {"selected_target":hex(pc), "selector_r0":vm.regs()["r0"],
                "touched_pixels":0, "declined":True,"selector_steps":pick}
    need(pc==LEAF[0],"wrong 16bit fill stock leaf")
    brush,=struct.unpack("<I",vm.read(P+32,4))
    expected_brush = {ROP_BLACK:0,ROP_WHITE:0xFFFFFF,ROP_COLOR:sc.color}[sc.rop]
    need(brush==expected_brush and statuses==([brush] if sc.rop!=ROP_COLOR else []),"unexpected brush dispatch")
    expected = bytearray(before)
    writes=[]
    color=brush&65535
    for y in range(sc.height):
        for x in range(sc.width):
            at=(sc.dy+y)*sc.pitch16+2*(sc.dx+x)
            prev,=struct.unpack_from("<H",before,at)
            struct.pack_into("<H",expected,at,color)
            writes.append((at,2,color,prev))
    vm.permitted=None
    seen=[]
    def input_desc(v):
        stage(v,replace(sc,color=brush))
        # Carry only stock-produced metadata output, not a provider response.
        v.put(P,struct.pack("<I",pc))
        v.permitted=((PIXELS,PIXELS+len(before)),(tool.STACK-0x100,tool.STACK+0x40))
    vm.run(b"",entry=pc,allowed=LEAF,abi={"r4":0,"r5":P},
           setup=input_desc,output_size=0,budget=15000,
           watch=((PIXELS,PIXELS+len(before),"software fill writes"),),
           observer=lambda e:seen.append((e["addr"]-PIXELS,e["size"],e["value"],e["before"]))
           if e["kind"]=="WRITE" else None)
    after=vm.read(PIXELS,len(before))
    need(expected==after and seen==writes and vm.regs()["r0"]==0,
         "real raster does not match the independent rectangular pixel set")
    return dict(selected_target=hex(pc),selector_steps=pick,selector_r0=0,declined=False,
                caller_rop=f"{sc.rop:04x}",painted_color565=f"{color:04x}",stock_brush_field_write=statuses,
                touched_pixels=len(seen),changed_pixels=sum(old!=new for _,_,new,old in seen),
                bytes_before=note(before),bytes_after=note(after),store_trace_sha256=note(canonical(seen)),
                actual_stock_leaf_steps=vm.steps,caller_buffer_only=True,guard_bytes_unchanged=True)


def run(repo,modules):
    vm,tool=runtime(repo,modules,"ddi.dll")
    base=next(fixtures())
    cases={
     "foreground_ascending_rows":replace(base,rop=ROP_COLOR,color=0x25D7),
     "black_over_existing_nonblack":replace(base,rop=ROP_BLACK),
     "white_over_existing_nonwhite":replace(base,rop=ROP_WHITE),
     "zero_width":replace(base,rop=ROP_COLOR,width=0),
     "zero_height":replace(base,rop=ROP_COLOR,height=0),
     "non_16bpp_declined":replace(base,rop=ROP_COLOR,mode=3),
     "undefined_brush_declined":replace(base,rop=ROP_COLOR,color=0xFFFFFFFF),
    }
    got={name:execute(vm,tool,k) for name,k in cases.items()}
    need([got[x]["touched_pixels"] for x in list(cases)[:3]]==[32]*3 and
         all(got[x]["touched_pixels"]==0 for x in list(cases)[3:]),"fill control counts drift")
    return dict(schema="mf7-native16bpp-fill-leaf-v1",module_sha256=MODULES["ddi.dll"][1],vm_sha256=VM_PIN,
      cases=got, live_provider=False,native_atlas_frame=False,real_ddraw_surface=False,
      software_primitive_not_a_line_or_label=True, release="BLOCKER 001 / NO_GO")


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("repo",type=Path);p.add_argument("modules",type=Path)
    print(canonical(run(**vars(p.parse_args()))).decode("ascii"))
