"""Bounded stock type195 label trim/copy/compare on exact stock map inputs."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from struct import pack,unpack_from

from atlas_fea_paths_mf5 import (
    BASE, CORE, NAV, HEADER, DISP, NODE, V, IDS, SLOT_BITS, sha, need, load,
    stop_before_allocation,
)

TEMP = 0x17500000
PTR = 0x17510000
ORIG_A, ORIG_B = DISP, DISP+0x100
SLOT32=0x10e0360
CALLS=((0xff8700,0xff8914),CORE)


def label(vm, row, bit):
    header,geom,head_steps = stop_before_allocation(vm,row,bit)
    want=header[0x10:0x34].split(b"\0",1)[0].rstrip(b' ')
    need(bool(want) and header[0]==195 and row[17:geom].rstrip(b"\0 ")==want,"unexpected original type195 label")
    vm.run(b"",entry=0x104b780,stop_at=0x104b7f6,
           allowed=(0x104b780,0x104b7f4),allowed_extra=CALLS,
           abi=dict(r4=V,r5=HEADER,r6=0),setup=lambda w:w.put(HEADER,header),
           budget=1500,output_size=0)
    scratch = vm.val(vm.ctx.registers["r14"])+4
    trimmed = vm.read(scratch,len(want)+1)
    need(trimmed==want+b"\0","actual stock right trim differs")
    trim_steps=vm.steps
    def stage(w):
        w.put(TEMP+4,trimmed.ljust(40,b"\0"));w.put(HEADER,header);w.put(DISP,bytes(0x80))
    vm.run(b"",entry=0x104b824,stop_at=0x104b836,
           allowed=(0x104b824,0x104b834),allowed_extra=CALLS,
           abi=dict(r4=0x4e,r11=DISP,r14=TEMP,r9=HEADER),setup=stage,budget=1000,output_size=0)
    result = vm.read(DISP,0x80)
    need(result[0x4c]==header[1] and result[0x4e:0x4e+len(trimmed)]==trimmed,
         "actual stock label object copy differs")
    return result,want,dict(record_sha256=sha(row),trimmed_label_sha256=sha(want),
         bytes_before_trim=len(header[0x10:0x34].split(b"\0",1)[0]),
         bytes_after_trim=len(want),header_steps=head_steps,trim_steps=trim_steps,copy_steps=vm.steps)


def sign(v):
    return (v>0)-(v<0)


def compare_labels(vm,a,b):
    def stage(w):
        w.put(ORIG_A,a);w.put(ORIG_B,b);w.put(PTR,pack("<II",ORIG_A,ORIG_B))
    vm.run(b"",entry=0x104ae04,allowed=(0x104ae04,0x104ae1a),allowed_extra=CALLS,
           abi=dict(r4=PTR,r5=PTR+4),setup=stage,budget=1500,output_size=0)
    r=vm.regs()["r0"]
    r=(r^0x80000000)-0x80000000
    return sign(r),vm.steps


def sort_args(vm, value, rows):
    rows_out=bytearray(64)
    rows_out[16:20]=pack("<I",2) # Caller-owned list length.
    def stage(w):
        w.put(V,rows_out);w.put(SLOT32,pack("<I",value))
        w.put(ORIG_A,rows[0]);w.put(ORIG_B,rows[1])
        w.put(PTR,pack("<II",ORIG_A,ORIG_B))
    cut=0x104a83a if value==190 else 0x104a75c
    vm.run(b"",entry=0x104a73a,stop_at=cut,allowed=(0x104a73a,0x104a838),
           allowed_extra=((0x104b778,0x104b77c),),abi=dict(r8=V,r12=PTR),setup=stage,
           budget=80,output_size=0)
    r=vm.regs(); target=0x104ae04 if value==190 else 0x104adec
    # r4 gets the caller list pointer in the real JSR delay slot, after cut.
    need((r["r0"],r["r5"],r["r6"],r["r7"])==(0x1057b40,2,4,target),
         "unexpected native sort preparation")
    return dict(descriptor32=value,stopped_before_sort_call=hex(cut),compare_function=hex(target),
         steps=vm.steps,actual_qsort_retired=False)


def run(repo, modules, media):
    m3,_,orig,cells,raws,parse,as_reader,pins=load(repo)
    vm,_=m3.runtime(repo,modules)
    result={}
    for edition,path in sorted(media.items()):
        blob=orig(edition,path)
        desc=parse(as_reader(blob),len(blob))["levels"]
        report=[]
        examples={}
        wants=set()
        for l,d in enumerate(desc):
            count=Counter()
            for k,_,_,cell,n in cells(blob,d):
                for kind,f,sub,p,x,y,mask,start,g,end in raws(cell,n):
                    if kind!=195:continue
                    txt=cell[start+17:g].rstrip(b"\0")
                    trimmed=txt.rstrip(b' ')
                    count["records"]+=1;count["trailing_spaces"]+=txt!=trimmed
                    count["high_bit_bytes"]+=sum(v>=128 for v in txt)
                    count["untrimmed_byte_total"]+=len(txt);count["max_length"]=max(len(txt),count["max_length"])
                    count["nonempty"]+=bool(trimmed)
                    bit=next((v for v in SLOT_BITS[l] if mask&v),0)
                    if bit and 1<=p<=6 and 1<=len(trimmed)<35 and trimmed not in wants and len(examples)<2:
                        tag="trailing" if txt!=trimmed else "no_trailing"
                        if tag not in examples:
                            examples[tag]=(l,k,bit,cell[start:end])
                            wants.add(trimmed)
            report.append(dict(level=l,counts=dict(count)))
        keys=tuple(sorted(examples))
        need(len(keys)==2,"missing original same-edition trim/no-trim controls")
        local={}
        selected=[]
        for k in keys:
            l,c,bit,row=examples[k]
            obj,w,receipt=label(vm,row,bit)
            selected.append((obj,w))
            local[k]=dict(level=l,cell=c,selected_bit=bit,**receipt)
        a,b=selected
        should=(a[1]>b[1])-(a[1]<b[1])
        pos=compare_labels(vm,a[0],b[0]); rev=compare_labels(vm,b[0],a[0]); eq=compare_labels(vm,a[0],a[0])
        need((pos[0],rev[0],eq[0])==(should,-should,0) and should!=0,"stock compare sign differs")
        v0=unpack_from(">I",blob,100+32)[0];v1=unpack_from(">I",blob,100+76+32)[0]
        need((v0,v1)==(0,190),"unknown original L0/L1 selector")
        result[edition]=dict(iso_sha256=pins[edition],per_level=report,controls=local,
             stock_compare_signs=[pos[0],rev[0],eq[0]], stock_compare_steps=[pos[1],rev[1],eq[1]],
             actual_compare_function_selection=[
                sort_args(vm,val,[a[0],b[0]]) for val in (v0,v1)])
    return dict(schema="mf005-native-FEA-type195-label-input-contract-v1",base_commit=BASE,
        original_type195=result,release="NO_GO",stock_code_modified=False,
        optical_io=False,atlas_glyph_draw=False,interpretation="Exact original label bytes are trimmed on the right and compared as bytes. No native fonts, locale, full scene, author names or resulting glyphs verified.")


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for k in ("repo","modules"): p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--original",action="append",required=True)
    a=p.parse_args();media={}
    for z in a.original:
        k,v=z.split("=",1);need(k in IDS and k not in media,"wrong original arguments")
        media[k]=Path(v)
    print(json.dumps(run(a.repo,a.modules,media),indent=2,sort_keys=True))
