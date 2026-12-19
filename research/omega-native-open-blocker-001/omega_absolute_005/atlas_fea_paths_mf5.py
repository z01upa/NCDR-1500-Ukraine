"""Bounded unchanged Siemens FEA vector/pen-up and wrapper replay (not a frame)."""
from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from fea_vector_mf5 import (
    PEN_UP, SCREEN_BREAK, decode_geometry, encode_parts, need, runs,
)

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
STAGES = "research/omega-native-open-blocker-001"
OLD_VM = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
IDS = ("7178", "7182", "7183", "7184", "7185", "7186", "7187", "7188")
NAV = 0xFD1000
CORE = (0x1FA1000,0x1FE0FFF)
OUT, NODE, STACK = 0x11000000,0x10000000,0x12001000
HEADER, DISP, STYLE, CONSUMED, OBJXY, POINTER = [0x17000000 + n*0x10000 for n in range(6)]
V, D, ROT, WND = [0x16000000 + n*0x100 for n in range(4)]
SLOT_BITS=((1,2,4,8),(1,2,4),(1,2),(1,2,4,8))
EXPECTED_190 = {0: (2,3), 1: (2,1), 2: (1,5)}
MODE3_PROBE = "eecf41157a40f9e2d410ba57b5536fbf913c31feaa1f75dd2234fd52db9710f8"
STYLE_TABLE = ((0x10C94B8,(3,1,5)),(0x10C94E4,(2,2,1)))
NO_NATIVE_PIXEL = dict(
    live_ce=False, live_data_manager=False, actual_graphics_surface=False,
    backend_called=False, framebuffer_observed=False, first_frame=False,
    stock_code_modified=False, fake_system_response=False, release="NO_GO",
)


def sha(b):
    return sha256(b).hexdigest()


def load(repo):
    root = repo/STAGES
    need(sha((root/'one_road/s4_field_291.py').read_bytes()) == OLD_VM, "wrong stock VM")
    sys.path[:0] = [str(root/p) for p in
       ('map_factory_003','map_factory_004','h14b_factory','h13_factory','h6_factory')]
    import pypcode
    need(pypcode.__version__=="3.3.3","wrong pypcode profile")
    import native_atlas_mf3 as m3
    from atlas_graph_lane_mf4 import project_and_choose
    from taxonomy import from_iso, cells, raw_records
    from map_open import fea, as_reader, ISOS
    return m3,project_and_choose,from_iso,cells,raw_records,fea,as_reader,ISOS


def stop_before_allocation(vm, row, bit):
    # Normalize the actual physical record through the real leaf, including
    # bytes type/flags/subtype, anchor, label and visibility, but not allocation.
    def setup(v):
        v.put(HEADER,bytes(80));v.put(CONSUMED,bytes(4));v.put(POINTER,bytes(4))
        v.put(STACK+20,struct.pack('<I',bit))
    calls=[]
    vm.run(row,entry=0x1013534,stop_at=0x101368A,
           allowed=(0x1013534,0x1013688),allowed_extra=((0xff8700,0xff8914),CORE),
           abi=dict(r4=HEADER,r5=NODE,r6=CONSUMED,r7=POINTER),
           setup=setup,budget=1500,output_size=0,
           watch=((CONSUMED,CONSUMED+4,'actual stock bytes consumed'),),observer=calls.append)
    raw=vm.read(HEADER,80)
    expects=struct.unpack_from('>BBHiiiB',row)
    need(struct.unpack_from('<BBHiii',raw)==expects[:-1], "wire/header fields disagree")
    need(int.from_bytes(vm.read(CONSUMED,4),'little')==len(row),"stock record accounting")
    geom_at=vm.regs()['r9']-NODE
    need(17<=geom_at<len(row) and row[geom_at-1]==0,"unexpected stock label/geometry cut")
    need(vm.read(POINTER,4)==bytes(4),"allocation unexpectedly written")
    return raw,geom_at,vm.steps


def stock_xy(vm, encoded, count, actual_header=None):
    expected = decode_geometry(encoded,count)
    hdr=actual_header or struct.pack('<I',0)+struct.pack('<I',count)+bytes(72)
    need(len(hdr)==80 and struct.unpack_from('<I',hdr,4)[0]==count,"incorrect explicit ABI header")
    marks=[]
    vm.run(encoded,entry=0x1013718,allowed=(0x1013718,0x1013886),
           abi=dict(r4=NODE,r5=HEADER,r6=OUT),setup=lambda v:v.put(HEADER,hdr),
           watch=((OUT,OUT+8*count,'genuine coordinate stores'),),
           observer=lambda e:marks.append(e) if e['kind']=='WRITE' and e['pc']=='0x01013834' else None,
           budget=max(350,80*count),output_size=8*count)
    got=vm.read(OUT,8*count)
    pts=tuple(struct.iter_unpack('<ii',got))
    need(pts==expected.display,"native signed vector decode differs from independent reference")
    need([ (e["addr"]-OUT)//8 for e in marks ]==sorted(expected.repeated_preceding+expected.zero_neighbors_only),
         "branch marker stores differ")
    return pts,dict(vertices=count,steps=vm.steps,stock_xyz_sha256=sha(got),
        repeated_preceding=list(expected.repeated_preceding),zero_neighbors_only=list(expected.zero_neighbors_only))


def display_prefix(vm, hdr):
    # Execute the original pre-allocation shape-header projection. A pointer
    # to explicit test geometry is associated only afterwards as an ABI input.
    def setup(v):
        v.put(HEADER,hdr);v.put(DISP,bytes(96))
    vm.run(b'',entry=0x104b8b8,stop_at=0x104b900,
           allowed=(0x104b8b8,0x104b8fe),abi=dict(r4=V,r5=HEADER,r6=DISP),
           setup=setup,budget=1000,output_size=0)
    result=vm.read(DISP,96)
    need(result[0x38]==hdr[0] and result[0x3a:0x3c]==hdr[2:4] and result[:4]==hdr[4:8]
         and result[0x14:0x37]==hdr[0x10:0x33] and result[0x37]==0,
         "display prefix drift")
    # On this exact flags=2/type190 profile the subsequent independent
    # flag-classification suffix writes no-anchor/line marker zero. No
    # allocation output is passed from the stopped prefix.
    guarded = bytearray(result)
    guarded[4:8] = bytes([0xa5])*4
    vm.run(b'',entry=0x104b90a,stop_at=0x104b966,
           allowed=(0x104b90a,0x104b964),abi=dict(r12=HEADER,r11=DISP),
           setup=lambda v:(v.put(HEADER,hdr),v.put(DISP,guarded)),budget=100,output_size=0)
    projected=vm.read(DISP,96)
    need(projected[4:8]==bytes(4) and projected[:4]==result[:4] and projected[0x38:]==result[0x38:],
         "kind190 flags=2 did not produce actual no-anchor line mode")
    return projected


def style(vm, hdr, disp):
    def setup(v):
        v.put(HEADER,hdr);v.put(DISP,disp);v.put(STYLE,bytes(8))
        v.put(STACK+16,struct.pack('<I',HEADER))
    vm.run(b'',entry=0x104b364,allowed=(0x104b364,0x104b48e),
           abi=dict(r4=DISP,r5=STYLE,r6=STYLE+4),setup=setup,budget=130,output_size=0)
    observed=struct.unpack('<II',vm.read(STYLE,8))
    low=hdr[2]
    need(hdr[0]==190 and low in EXPECTED_190 and observed==EXPECTED_190[low],"unknown kind190 style selector")
    return observed,vm.steps


def all_projected(vm, geo):
    real=[p for p in geo if p!=PEN_UP]
    need(bool(real),"empty projected path")
    anchor=tuple((min(c)+max(c))//2 for c in zip(*real))
    extent=max(16,2*max(max(c)-min(c) for c in zip(*real)))
    need(extent<1_600_000,"viewport outside reviewed numeric micro-test")
    def setup(v):
        state=bytearray(64)
        state[0x20:0x28]=struct.pack('<II',WND,D);state[0x3c:]=struct.pack('<I',ROT)
        v.put(V,state);v.put(D,struct.pack('<4i',extent,extent,*anchor))
        v.put(ROT,struct.pack('<6i',0,0,32768,0,240,104))
        v.put(WND,struct.pack('<4i',104,240,209,480))
    def trunc(n,d):return (-1 if n<0 else 1)*(abs(n)//d)
    rows=[]
    steps=0
    for x,y in geo:
        if (x,y)==PEN_UP:
            rows.append(SCREEN_BREAK);continue
        vm.run(struct.pack('<ii',x,y),entry=0x104bbb4,allowed=(0x104bbb4,0x104be78),
               allowed_extra=((NAV,0x10B3FFF),CORE),abi=dict(r4=V,r5=NODE,r6=OUT),
               setup=setup,budget=2500,output_size=8)
        actual=struct.unpack('<ii',vm.read(OUT,8))
        want=(240+trunc((x-anchor[0])*480,extent),209-104-trunc((y-anchor[1])*209,extent))
        need(vm.regs()['r0']==0 and actual==want,"stock vertex projection disagrees with integer control")
        rows.append(actual);steps+=vm.steps
    return tuple(rows),steps


def consume_runs(vm, display, sty, screen):
    points=b''.join(struct.pack('<ii',*p) for p in screen)
    obj=bytearray(display)
    need(obj[4:8]==bytes(4), "stock object not in exact line mode")
    obj[8:12]=struct.pack('<I',OBJXY)
    def setup(v):
        v.put(DISP,obj);v.put(OBJXY,points)
        v.put(HEADER,struct.pack('<I',DISP))
    # Stock display dispatcher is separable from graphics. Stop on entry of
    # selected wrapper; capture actual arguments, never patch a surface.
    target=0x10780d0
    vm.run(b'',entry=0x104ae80,stop_at=target,
           allowed=(0x104ae80,0x104b122),allowed_extra=((NAV,0x10B3FFF),CORE),
           abi=dict(r4=DISP,r5=sty[0],r6=sty[1]),setup=setup,budget=3000,output_size=0)
    regs=vm.regs()
    first_r4, first_n=regs['r4'],regs['r5']
    first=tuple(struct.iter_unpack('<ii',vm.read(first_r4,8*first_n)))
    want=runs(screen,SCREEN_BREAK)
    need(first==want[0] and first_n==len(want[0]),"actual wrapper did not consume the expected first stroke")
    first_steps=vm.steps

    # Observe each contiguous original run in separate fresh calls of only
    # the stock scan. No pretend successful draw between pieces.
    next_i=0
    all_runs=[]
    for chunk in want:
        vm.run(b'',entry=0x104af0a,stop_at=0x104afd2,allowed=(0x104af0a,0x104afcc),
               abi=dict(r12=next_i,r14=HEADER),setup=setup,budget=1500,output_size=0)
        regs=vm.regs()
        i=vm.val(vm.ctx.registers['r13'])
        n=regs['r11']
        need(i>=next_i and regs['r12']==i+n and tuple(screen[i:i+n])==chunk,
             "stock marker-bounded run iterator differs")
        all_runs.append(dict(first_index=i,count=n,steps=vm.steps))
        next_i=i+n
    return dict(wrapper_before=hex(target),actual_style_words=list(sty),
                first_wrapper_steps=first_steps,
                projected_xy_sha256=sha(points),
                expected_original_runs=len(want),stock_run_slices=all_runs,
                wrappers_returned=False,pixels=False)


def observe_original(vm,row,bit):
    typed,at,s=stop_before_allocation(vm,row,bit)
    n=struct.unpack_from('<I',typed,4)[0]
    xy,dec=stock_xy(vm,row[at:],n,typed)
    witness=dict(native_header_steps=s,native_shape=dec,record_sha256=sha(row),
                 subtype=struct.unpack_from('<H',typed,2)[0])
    disp=display_prefix(vm,typed)
    sty,sty_steps=style(vm,typed,disp)
    screen,sc_steps=all_projected(vm,xy)
    need(typed[1]==2,"only exact type190 flags=2 profile is tested")
    return dict(**witness, coordinate_projection_steps=sc_steps, native_style_steps=sty_steps,
                **consume_runs(vm,disp,sty,screen))


def catalogue(blob,cell_fn,raw_fn,fea,as_reader):
    report=[]; selected={}; multisets=[]
    for level,d in enumerate(fea(as_reader(blob),len(blob))["levels"]):
        flags=struct.unpack_from(">I",blob,100+76*level+32)[0]
        count=Counter()
        clusters=Counter()
        masks=Counter()
        directions=Counter()
        for ci,_,_,cell,n in cell_fn(blob,d):
            for kind,f,sub,p,ax,ay,mask,st,at,z in raw_fn(cell,n):
                if kind!=190:
                    continue
                need(level>0 and f==2 and sub&255 in EXPECTED_190 and not cell[st+17:at].rstrip(b"\0 "),
                     "original differentiating type190 profile outside reviewed mask/flag/label/style")
                info=decode_geometry(cell[at:z],p)
                stroke=runs(info.display)
                count["records"]+=1
                count["vertices"]+=p
                count["repeated_preceding_markers"]+=len(info.repeated_preceding)
                count["zero_neighbors_only_markers"]+=len(info.zero_neighbors_only)
                count["records_with_pen_up"]+=bool(info.repeated_preceding or info.zero_neighbors_only)
                count["multiple_draw_runs"]+=len(stroke)>1
                count["nonempty_runs"]+=len(stroke)
                count["singleton_runs"]+=sum(len(x)==1 for x in stroke)
                false_edges=sum(a[-1]!=b[0] for a,b in zip(stroke,stroke[1:]))
                count["false_connections_if_joining_runs"]+=false_edges
                count["records_with_false_connections_if_joining_runs"]+=bool(false_edges)
                count["nonzero_wire_links_not_drawn"]=count["nonzero_wire_links_not_drawn"]+sum(
                    a!=b and PEN_UP in (c,e) for a,b,c,e in zip(
                        info.absolute,info.absolute[1:],info.display,info.display[1:]))
                # Exact repeated drawable strokes, orientation independent,
                # never join across a pen-up and never infer a street class.
                for subpath in stroke:
                    if len(subpath)>=2:
                        tag=sha(b''.join(struct.pack(">ii",*p) for p in min(subpath,subpath[::-1])))
                        directions[tag]+=1
                count["trailing_duplicate_is_material"]+=info.absolute[-1]==info.absolute[-2]
                masks[mask]+=1
                clusters[f"{sub >> 8}:{sub & 255}"]+=1
                bits=[b for b in SLOT_BITS[level] if b&mask]
                if p>36 or not bits or len(stroke)>8:
                    continue
                # Select deterministic short per-level/low witnesses and a
                # multi-stroke and less common surrounding-zero exemplar.
                witnesses=[f"L{level}-low{sub&255}"]
                if len(stroke)>1 and all(len(v)>=2 for v in stroke):
                    witnesses.append("multi_stroke")
                if info.zero_neighbors_only:
                    witnesses.append("zero_neighbors_only")
                for tag in witnesses:
                    if tag not in selected:
                        selected[tag]=(level,ci,bits[0],cell[st:z])
        multisets.append(directions)
        report.append(dict(level=level,descriptor_selector32=flags,counts=dict(count),
                           style_high_low_counts=dict(sorted(clusters.items())),masks=dict(sorted(masks.items()))))
    overlaps={}
    for a,b in ((1,2),(1,3),(2,3)):
        fine,coarse=multisets[a],multisets[b]
        intersect=sum((fine&coarse).values())
        overlaps[f"{a}:{b}"]=dict(left_runs=sum(fine.values()),right_runs=sum(coarse.values()),
             exact_orientation_free_multiset=intersect,
             right_runs_not_exact_copy=sum(coarse.values())-intersect)
    return report,selected,overlaps


def run(repo,modules,media,author_fea):
    m3,pick,from_iso,cell_fn,raw_fn,fea,as_reader,pins=load(repo)
    vm,_=m3.runtime(repo,modules)
    for adr,want in STYLE_TABLE:
        vm.mem.clear()
        need(struct.unpack("<III",vm.read(adr,12))==want,"wrong pinned style rows")
    result={}
    for edition in sorted(media):
        blob=from_iso(edition,media[edition])
        report, controls, overlaps = catalogue(blob,cell_fn,raw_fn,fea,as_reader)
        selector=pick(m3,vm,blob)
        needed=[0,190,190,190]
        need(selector["descriptor_flags32"]==needed and selector["graph_lane_eligible_count"]==12,
             "unexpected original graph lane under native selector")
        seen={}
        for key,(lv,ci,bit,row) in sorted(controls.items()):
            seen[key]=dict(level=lv,cell=ci,slot_bit=bit,**observe_original(vm,row,bit))
        result[edition]=dict(iso_sha256=pins[edition],fea_sha256=sha(blob),catalogue=report,
             scale_mappings=selector["mapping_count"],
             mp0_graph_lane_eligible=selector["graph_lane_eligible_count"],controls=seen,
             exact_inter_level_stroke_overlaps=overlaps)
    author_record={}
    if author_fea:
        blob=author_fea.read_bytes()
        need(sha(blob)==MODE3_PROBE,"wrong exact MF004 FEA")
        report,controls,_=catalogue(blob,cell_fn,raw_fn,fea,as_reader)
        actual=pick(m3,vm,blob)
        need(not controls and all(not r["counts"] for r in report),"MF004 acquired unreviewed kind190")
        need(actual["descriptor_flags32"]==[0,0,0,0] and actual["graph_lane_eligible_count"]==39,
             "unexpected MF004 graph lane difference")
        author_record=dict(fea_sha256=sha(blob),catalogue=report,
             scale_mappings=actual["mapping_count"],mp0_graph_lane_eligible=actual["graph_lane_eligible_count"],
             proposed_190_field_changes=0, reason="coarse vector coverage and author style mapping not established")

    # Independent authored numeric geometry, never labels or metadata. Three
    # stock decode-selected runs with no fabricated file/allocator status.
    parts=(((131,31),(134,33)),((145,49),(148,45),(149,47)),((161,46),(160,50)))
    payload=encode_parts(parts)
    decoded,proof=stock_xy(vm,payload,sum(map(len,parts))+len(parts)-1)
    need(runs(decoded)==parts,"authored multipart vector stock roundtrip")
    # Opposite case: persistent coordinate base, even when intermediate point not emitted.
    special_pts=((0,0),(0,0),(8,1),(8,1),(9,1))
    special_payload=struct.pack('>ii',*special_pts[0])+b''.join(
        struct.pack('>hh',b[0]-a[0],b[1]-a[1]) for a,b in zip(special_pts,special_pts[1:]))
    _,special=stock_xy(vm,special_payload,len(special_pts))
    need(special["zero_neighbors_only"]==[2],"native second marker discriminator")
    return dict(schema="mf005-fea-vector-and-atlas-paths-v1",base_commit=BASE,**NO_NATIVE_PIXEL,
         originals=result, author_exact_MF004=author_record,
         authored_detached_geometry_only=dict(input_parts=len(parts),geometry_sha256=sha(payload),
               record_or_resource_written=False,stock_decode=proof),
         synthetic_marker_discriminator=special,
         input_boundary="Host ISO cell read/decompression; unchanged stock local header, delta, style, projection, run scan and wrapper handoff; runtime services not supplied.")


def cli():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--modules",type=Path,required=True)
    p.add_argument("--original",action="append",required=True,metavar="ID=ISO")
    p.add_argument("--author-fea",type=Path)
    a=p.parse_args()
    files={}
    for z in a.original:
        k,v=z.split("=",1)
        need(k in IDS and k not in files,"unknown or duplicate original edition")
        files[k]=Path(v)
    print(json.dumps(run(a.repo,a.modules,files,a.author_fea),indent=2,sort_keys=True))


if __name__=="__main__":
    cli()
