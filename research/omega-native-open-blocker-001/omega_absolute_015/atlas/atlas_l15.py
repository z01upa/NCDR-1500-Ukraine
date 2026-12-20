#!/usr/bin/env python3
"""Type-195 FEA absolute label geometry to stock text queue intake, locally.

The only mutable state is explicit normal numerical test arguments and local
scratch. No FILESYS, dispatcher, allocator, surface, font or render returned.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

BASE="7ca5eeff19c899cbe3550819282d80dbee7473d6"
TREE="research/omega-native-open-blocker-001"
ISO="0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
FEA="dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b"
STATUS="BLOCKER 001 / NO_GO"
DEP={
    "omega_absolute_005/atlas_fea_paths_mf5.py":"20492768da61cd5aa47d2f8d3a2e5df2159c98a39ef9046d863b9bd884315bf7",
    "omega_absolute_005/atlas_fea_text_mf5.py":"5c8f32cae0d2c2d1b893935e530c684b0acada4e45ec4f2c0426ec49ce659a45",
    "omega_absolute_005/fea_vector_mf5.py":"152b1cd9ff19130238ceee751f740b4293fe5e6ccf5f492e678ce64543e89262",
    "map_factory_003/native_atlas_mf3.py":"ae95622aee552b2c8070793fbb492b90b5c733f61a28e4873a6c729ca5d9e66d",
    "map_factory_003/atlas_mf3.py":"050e74ef1280957ab3377ca57044febd09f26e05b7b45f1e33c260e030e039ae",
    "map_factory_004/atlas_graph_lane_mf4.py":"029f699a01e9e210936a4a1e702c665de89503a4e41ef96f358fe72af609d80b",
    "one_road/s4_field_291.py":"9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
    "h14b_factory/taxonomy.py":"c25bc79d5ccd34956cfe6ea283e7cb56ea20dbe4cbef56c6f3251d88c0680115",
    "h13_factory/map_open.py":"c3bfa35637f59abc2dcb7978a0c9a0331fb91a170a41ae55b947377706652ed9",
    "h13_factory/cell_open.py":"1d54abf809720308be8421802a5669239124e750757fc5f4cbdfc32e2328389b",
}
W,H=320,200
GEO=0x17610000
LABEL=0x17620000
STR=LABEL+0x4e
CLIP=0x17630000
GUARD=b'\xa7'*16
DEC=(0x101369e,0x1013702)
PROJ=(0x104bbb4,0x104be78)
LAYOUT=(0x1077d10,0x10780c0)
QUEUE=0x1074ce8
CONTEXT=0x100adbc
CONTROL=((1,9450,3),(1,9892,1),(1,23577,18),(1,26609,3),
         (2,351,5),(2,353,1),(2,717,23),(2,953,52),
         (3,23,6),(3,45,11),(3,73,75),(3,180,66))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(condition, message):
    if not condition:
        raise ValueError(message)


def exact_repo(repo):
    need(subprocess.check_output(("git","-C",str(repo),"rev-parse","HEAD"),text=True).strip()==BASE,
         "wrong immutable OMEGA 014 commit")
    for path, digest in DEP.items():
        need(sha((repo/TREE/path).read_bytes())==digest,"wrong prior helper: "+path)


def tz(n,d):
    need(d>0,"expected positive projection extent")
    return (-1 if n<0 else 1)*(abs(n)//d)


def viewport(center, extent, turn, f5):
    need(type(extent) is int and 128<=extent<=100000 and turn in range(4),
         "outside reviewed normal viewport")
    cos,sin=((32768,0),(0,32768),(-32768,0),(0,-32768))[turn]
    def write(v):
        data=bytearray(64)
        struct.pack_into("<3I",data,0x1c,CLIP,f5.WND,f5.D)
        struct.pack_into("<I",data,0x3c,f5.ROT)
        v.put(f5.V,data)
        v.put(f5.WND,struct.pack("<4i",209-H//2,W//2,H,W))
        v.put(f5.ROT,struct.pack("<6i",0,0,cos,sin,W//2,209-H//2))
        v.put(CLIP,struct.pack("<4i",0,0,H,W))
        v.put(f5.D,struct.pack("<4i",extent,extent,*center))
    def oracle(p):
        x,y=tz((p[0]-center[0])*W,extent),tz((p[1]-center[1])*H,extent)
        a,b=((x,y),(-y,x),(-x,-y),(y,-x))[turn]
        return W//2+a,H//2-b
    return write,oracle


def load_inputs(repo,modules,original):
    exact_repo(repo)
    stage=repo/TREE
    sys.path.insert(0,str(stage/"omega_absolute_005"))
    import atlas_fea_paths_mf5 as f5
    import atlas_fea_text_mf5 as text_leaf
    m3,_,iso,_,raw_records,fea,reader,pins=f5.load(repo)
    need(pins["7184"]==ISO,"unexpected inherited ISO pin")
    b=iso("7184",original)
    need(sha(b)==FEA,"wrong original FEA")
    from cell_open import unpack_cell
    levels=fea(reader(b),len(b))["levels"]
    controls=[]
    for level,cell,i in CONTROL:
        d=levels[level]
        gx,gy=d["grid"]
        need(0<=cell<gx*gy,"invalid control-cell ordinal")
        off=d["directory_offset"]+10*cell
        a,n,c,z=struct.unpack_from(">IIHI",b,off)
        need(a<z<=len(b) and 0<n<=65535 and i<c,"invalid control extent")
        data=unpack_cell(b[a:z],n)
        k,f,sub,count,x,y,m,start,g,end=list(raw_records(data,c))[i]
        label=data[start+17:g-1].rstrip(b" ")
        need(k==195 and f==7 and 1<=len(label)<=34 and count==2 and len(data[g:end])==16 and m,
             "reviewed label sample changed")
        controls.append((level,cell,i,data[start:end],d))
    v,_=m3.runtime(repo,modules)
    return f5,text_leaf,v,controls


def decoded_geometry(vm, f5, header, wire):
    count,=struct.unpack_from("<I",header,4)
    need(header[0]==195 and count==2 and len(wire)==16,"not reviewed type195 absolute payload")
    before=GUARD+bytes([0xc3])*len(wire)+GUARD
    def setup(w):
        w.put(f5.HEADER,header)
        w.put(GEO-len(GUARD),before)
    stores=[]
    vm.run(wire,entry=DEC[0],stop_at=0x1013704,allowed=DEC,
           abi={"r8":f5.HEADER,"r9":f5.NODE,"r5":GEO},setup=setup,output_size=0,
           watch=((GEO,GEO+len(wire),"stock absolute label words"),),observer=stores.append,budget=250)
    result=vm.read(GEO,len(wire))
    want=struct.pack("<4i",*struct.unpack(">4i",wire))
    got=[(e["addr"]-GEO,e["size"]) for e in stores if e["kind"]=="WRITE"]
    need(result==want and got==[(0,4),(4,4),(8,4),(12,4)] and vm.read(GEO-16,32+len(wire))==GUARD+want+GUARD,
         "stock absolute label decode or guard mismatch")
    return result,dict(output_sha256=sha(result),steps=vm.steps,word_stores=len(got))


def integer_hypot(dx,dy):
    if dx==dy==0:
        return 0
    x,y=abs(dx),abs(dy)
    shift=0
    while max(x,y)>21844:
        x>>=1
        y>>=1
        shift+=1
    v=x*x+y*y
    q,p=v,1
    while q>2*p:
        p*=2
        q//=2
    t=(p+q)//2
    # Exactly one stock Newton refinement for the ordinary label path.
    return ((v//t+t)//2)<<shift


def projection(vm,f5,hdr,obj,geo,view):
    setup,project=view
    witness=[]
    body=bytearray(obj)
    body[0x20:0x3c]=bytes([0xcc])*28
    # An existing x/y header identity, not an externally created graphic surface.
    struct.pack_into("<2i",body,0,*struct.unpack_from("<2i",hdr,8)[::-1])
    def init(w):
        setup(w);w.put(LABEL-16,GUARD+body+GUARD);w.put(GEO,geo)
    allowed=(PROJ,(f5.NAV,0x10b3fff),f5.CORE)
    vm.run(b"",entry=0x104b80c,stop_at=0x104b896,allowed=(0x104b80c,0x104b894),
           allowed_extra=allowed,abi={"r8":f5.V,"r9":f5.HEADER,"r11":LABEL,"r12":GEO,"r14":f5.STACK+0x1c},
           setup=lambda w:(init(w),w.put(f5.HEADER,hdr),
             w.put(f5.STACK+0x20,obj[0x4e:0x76])),
           watch=((LABEL+0x20,LABEL+0x3c,"stock label projection"),),observer=witness.append,
           budget=2800,output_size=0)
    result=vm.read(LABEL,len(body))
    logical=tuple(struct.iter_unpack("<2i",geo))
    p,q=map(project,logical)
    words=(integer_hypot(q[0]-p[0],q[1]-p[1]),hdr[3],hdr[2],*p,*q)
    got=[(e["addr"]-LABEL,e["size"]) for e in witness if e["kind"]=="WRITE"]
    need(struct.unpack_from("<7i",result,0x20)==words and
         got==[(i,4) for i in (0x24,0x28,0x2c,0x30,0x34,0x38,0x20)] and
         vm.read(LABEL-16,16)==GUARD and vm.read(LABEL+len(body),16)==GUARD,
         "stock text dependent projection differs")
    return result,dict(steps=vm.steps,projection_pair_sha256=sha(result[0x2c:0x3c]),
                       screen_span_estimate=words[0],projection_entry_stores=len(got))


def dispatch(vm,f5,obj,view, *, intake=True):
    setup,_=view
    def init(w):
        setup(w);w.put(LABEL-16,GUARD+obj+GUARD)
    seen=[]
    try:
        vm.run(b"",entry=LAYOUT[0],stop_at=QUEUE,allowed=LAYOUT,
               allowed_extra=((0xff8700,0xff8914),f5.CORE),
               abi={"r4":f5.V,"r5":LABEL,"r6":STR},setup=init,output_size=0,
               observer=seen.append,watch=((LABEL,LABEL+len(obj),"label buffer"),),budget=2600)
    except ValueError as e:
        if str(e)!="external control transfer ffff0000":
            raise
        need(not intake,"unexpected label rejection")
        need(vm.read(LABEL-16,16)==GUARD and vm.read(LABEL+len(obj),16)==GUARD,
             "rejected label crossed object guards")
        return None, dict(queue_called=False, steps=vm.steps,background_graphics_invoked=False)
    need(intake,"unexpected label queued")
    r=vm.regs()
    need(STR<=r["r6"]<LABEL+len(obj),"unrelated queue string")
    after=vm.read(LABEL,len(obj))
    string=after[r["r6"]-LABEL:].split(b"\0",1)[0]
    args=struct.unpack("<5i",vm.read(r["r15"]+16,20))
    need(vm.read(LABEL-16,16)==GUARD and vm.read(LABEL+len(obj),16)==GUARD,
         "label crossed object guards")
    return (r["r4"],r["r5"],r["r7"],args,string),dict(
         queue_called=False, ordinary_queue_arguments_observed=True,steps=vm.steps,
         text_sha256=sha(string),style=r["r7"],orientation_words=list(args[:2]))


def intake_prefix(vm,f5,packet):
    x,y,style,stack,text=packet
    def init(w):
        w.put(STR,text.ljust(41,b"\0"))
        w.put(f5.STACK+16,struct.pack("<5i",*stack))
    events=[]
    vm.run(b"",entry=QUEUE,stop_at=CONTEXT,allowed=(QUEUE,0x1074d4e),
           allowed_extra=((0xff8700,0xff8914),f5.CORE),
           setup=init,abi={"r4":x,"r5":y,"r6":STR,"r7":style},
           watch=((f5.STACK-208,f5.STACK-140,"stock text intake stack"),),observer=events.append,
           output_size=0,budget=1100)
    r=vm.regs()
    expected=text[:40].rstrip(b" ")+b"\0"
    need(vm.read(r["r15"]+0x24,len(expected))==expected,
         "stock intake string copy mismatch")
    return dict(text_intake_prefix=True,steps=vm.steps,normalized_text_sha256=sha(expected),
                graphics_context_accessor_called=False,stock_glyph_stores=0)


def label_oracle(text, p, q, low_subtype, clip=(0,0,H,W)):
    """Independently compute the observed original flags=7 display request."""
    style=3
    if text[:3] in (b"US-",b"US "):
        text=text[3:];style=1
    elif text[:2] in (b"I-",b"I "):
        text=text[2:];style=2
    elif len(text)>6:
        return None
    text=text.replace(b"0",b"O")
    y0,x0,h,w=clip
    x=p[0]+tz(q[0]-p[0],4)-4*len(text)
    y=p[1]+tz(q[1]-p[1],4)-6
    if not (x0<=x<=x0+w and y0<=y<=y0+h):
        return None
    # This candidate gates layout, but the queue receives the second point.
    return q[0],q[1],style,(0,0,-1,0,low_subtype),text


def source_packet(vm,f5,tl,row,view):
    bit=row[16]&-row[16]
    hdr,n,s=f5.stop_before_allocation(vm,row,bit)
    obj,tr,_=tl.label(vm,row,bit)
    decoded,decode_report=decoded_geometry(vm,f5,hdr,row[n:])
    obj,projection_report=projection(vm,f5,hdr,obj,decoded,view)
    p,q=tuple(struct.iter_unpack("<2i",decoded))
    compare=tuple(struct.unpack_from("<2i",hdr,8))
    exp=label_oracle(tr,view[1](p),view[1](q),hdr[2])
    packet,dispatch_report=dispatch(vm,f5,obj,view,intake=exp is not None)
    need(packet==exp,"stock label point proposal differs from independent oracle")
    consumed=intake_prefix(vm,f5,packet) if packet is not None else None
    return (packet,dict(native_geometry=decode_report,native_projection=projection_report,
                native_layout=dispatch_report,native_queue_intake=consumed,
                record_sha256=sha(row),header_projection_is_distinct=view[1](compare)!=view[1](q),
                absolute_anchors_equal=p==q,header_steps=s,
                text_rewrite_applied=packet is not None and packet[-1]!=tr),obj)


def original_proof(vm,f5,tl,item):
    lev,idx,i,row,_=item
    pt=struct.unpack_from(">2i",row,len(row)-8)
    rows=[]
    for turn in (0,1):
        # Explicit ordinary camera pan and turn, independent integer oracle.
        view=viewport((pt[0]+32,pt[1]-16),512,turn,f5)
        packet,rec,_=source_packet(vm,f5,tl,row,view)
        need(packet is not None,"pinned original label failed intake witness")
        rec["turn_degrees"]=turn*90;rows.append(rec)
    return dict(level=lev,cell=idx,row=i,cameras=rows)


def controls_proof(vm,f5,tl,row):
    points=struct.unpack_from(">2i",row,len(row)-8)
    cx,cy=points
    view=viewport((cx,cy),512,0,f5)
    base,_,_=source_packet(vm,f5,tl,row,view)
    # Contrasts stay private: this is a local copy of a normal label record.
    # Changing only header XY cannot substitute the absolute label point.
    pert=bytearray(row)
    struct.pack_into(">2i",pert,8,cx+60,cy-42)
    other,pr,_=source_packet(vm,f5,tl,bytes(pert),view)
    need(base==other and pr["header_projection_is_distinct"],"header-only negative changed text proposal")
    # Keep the same header; move only the second absolute point.
    pert=bytearray(row)
    struct.pack_into(">2i",pert,len(pert)-8,cx+48,cy+24)
    second,pr,_=source_packet(vm,f5,tl,bytes(pert),view)
    need(second!=base and second[0]-base[0]==30 and second[1]-base[1]==-9 and
         not pr["absolute_anchors_equal"] and pr["native_projection"]["screen_span_estimate"]==31,
         "stock second point contrast failed")
    # Native visibility must independently stop at hidden slot, no geometry allocation.
    hi=next(b for b in (1,2,4,8) if not b&row[16])
    def init(v):
        v.put(f5.HEADER,bytes(80));v.put(f5.CONSUMED,bytes(4));v.put(f5.POINTER,bytes(4))
        v.put(f5.STACK+20,struct.pack("<I",hi))
    vm.run(row,entry=0x1013534,allowed=(0x1013534,0x1013714),
           allowed_extra=((0xff8700,0xff8914),f5.CORE),setup=init,
           abi=dict(r4=f5.HEADER,r5=f5.NODE,r6=f5.CONSUMED,r7=f5.POINTER),
           budget=1500,output_size=0)
    need(vm.regs()["r0"]==1 and vm.read(f5.POINTER,4)==bytes(4) and
         struct.unpack("<I",vm.read(f5.CONSUMED,4))[0]==len(row),"hidden slot attempted output")
    clipped,clipping,_=source_packet(vm,f5,tl,row,viewport((cx+152,cy),320,0,f5))
    edge,_,_=source_packet(vm,f5,tl,row,viewport((cx+140,cy),320,0,f5))
    need(clipped is None and edge[:2]==(20,100),"stock placement clipping contrast")
    suffix=row[-16:]
    def sample(label):
        need(1<=len(label)<=13 and b"\0" not in label,"invalid private authored label")
        return source_packet(vm,f5,tl,row[:17]+label+b"\0"+suffix,view)
    us,_,_=sample(b"US-701")
    interstate,_,_=sample(b"I 107")
    plain,_,_=sample(b"N-701")
    too_long,length,_=sample(b"N-10001")
    need([q[2] for q in (us,interstate,plain)]==[1,2,3] and
         [q[-1] for q in (us,interstate,plain)]==[b"7O1",b"1O7",b"N-7O1"] and too_long is None,
         "native road-shield style or text/length contrast changed")
    return dict(header_changed_no_queue_arg_change=True,only_second_absolute_point_changes_queue_args=True,
                clipped_centered_candidate_but_positive_second_anchor=True,
                native_view_clip_rejection_steps=clipping["native_layout"]["steps"],
                native_length_limit_rejection_steps=length["native_layout"]["steps"],
                local_prefix_style_ids=[us[2],interstate[2],plain[2]],zero_to_capital_o_confirmed=True,
                nonzero_span_stock_matches_independent=True,hidden_slot_return=1,
                hidden_slot_no_geometry_object=True,hidden_mask_steps=vm.steps)


def experiment(repo,modules,original):
    f5,tl,vm,controls=load_inputs(repo,modules,original)
    rows=[original_proof(vm,f5,tl,row) for row in controls]
    controls_checks=controls_proof(vm,f5,tl,controls[0][3])
    views=[c for r in rows for c in r["cameras"]]
    n=sum(c["header_projection_is_distinct"] for c in views)
    need(n==12 and len(views)==24,"unexpected original anchor contrasts")
    return dict(schema="omega015-native-fea-label-queue-intake-v1",base_commit=BASE,status=STATUS,
      original_iso_sha256=ISO,source_fea_sha256=FEA,labels=rows,independent_controls=controls_checks,
      original_record_count=len(rows),local_cameras=len(views),header_projection_distinct_instances=n,
      original_text_rewrite_instances=sum(q["text_rewrite_applied"] for q in views),
      live_atlas=False,live_w32a=False,live_data_manager=False,actual_text_surface=False,
      native_glyph_pixels=0,live_graphics_provider=False,gates_promoted=[],media_created=False)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("repo","modules","original"):
        p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args(argv)
    try:
        d=experiment(a.repo.resolve(strict=True),a.modules.resolve(strict=True),a.original.resolve(strict=True))
    except (ValueError,OSError,KeyError,StopIteration,subprocess.SubprocessError) as e:
        print(f"atlas_l15: {e}",file=sys.stderr)
        return 2
    print(json.dumps(d,indent=2,sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
