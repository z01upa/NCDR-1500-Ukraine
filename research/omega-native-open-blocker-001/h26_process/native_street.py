"""H26: native street ordering, enrichment, zero query and slot on S7 in a physical lab MP0."""
import argparse
import importlib.util
import json
import struct
import sys
from pathlib import Path
from hashlib import sha256

ROOT=Path(__file__).resolve().parent.parent
def cli():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("mp0","rd","s7_manifest","s7_container_receipt","bnl_mp0","modules","vm","reader"):
        p.add_argument(name,type=Path)
    p.add_argument("--mp0-sha256",required=True)
    p.add_argument("--s7-manifest-sha256",required=True)
    p.add_argument("--rd-sha256",required=True)
    p.add_argument("--receipt-sha256",required=True)
    p.add_argument("--root",type=Path,default=ROOT)
    return p.parse_args()

def need(pred,msg):
    if not pred:raise ValueError(msg)

def sha(b):return sha256(b).hexdigest()
def pin(path,digest):
    raw=path.read_bytes()
    need(sha(raw)==digest,f"revision mismatch: {path.name}")
    return raw

def u(n):return struct.pack("<I",n)
def get(b,off=0):return struct.unpack_from("<I",b,off)[0]
def half(b,off=0):return struct.unpack_from("<H",b,off)[0]
def key(q):return f"0x{q:08x}"

def deps(args):
    sys.path.insert(0,str(args.root/"h23_process"))
    sys.path.insert(0,str(args.root/"h24_process"))
    import native_address as na
    import spatial_order as so
    # Reuse exact physical-buffer and slot tests, not their H25 scenarios.
    source=args.root/"h25_process"/"native_position.py"
    data=pin(source,"e4bbd1351872ae452b36cd7b7c1f0bf970b31375b5d68d389f61c03cea8a0c90")
    prefix,mark,_=data.partition(b"\ncases=[read_case")
    need(bool(mark),"wrong H25 helper boundary")
    f={"__file__":str(source)}
    before=sys.argv
    sys.argv=[str(source),str(args.bnl_mp0),str(args.modules),str(args.vm),
              "--h24",str(args.root/"h24_process"/"internal_geometry.py")]
    try:exec(compile(prefix,str(source),"exec"),f)
    finally:sys.argv=before
    pin(args.reader,"773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c")
    spec=importlib.util.spec_from_file_location("h26_independent_mp0",args.reader)
    reader=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    return na,so,f,reader

def math_rect(r):
    x,y,dx,dy=struct.unpack_from("<4i",r,8)
    need(dx>=0 and dy>=0,"non-ordered RD bounds")
    return (x,y,x+dx,y+dy)

def cover(M,mp0,r):
    S,F=M[1:3]; make=F["make"];N,O,T=(F[k] for k in ("NODE","OUT","STACK"))
    rows=get(mp0,86)
    need(rows>0 and rows==half(mp0,112) and 114+28*rows<len(mp0),"MP0 catalogue geometry")
    wire=[mp0[114+24*i:130+24*i] for i in range(rows)]
    norm=[]
    for b in wire:
        z,v=F["run"](b,*S.MP0_RECT,dict(r4=O,r5=N),16,budget=150)
        need(z==b,"stock changed expected rectangle words")
        norm.append(z)
    rect,v=F["run"](r,*S.RD_RECT,dict(r11=N+8,r12=O),0x44,stop=S.RD_RECT[1]+2,
                    setup=lambda vm:vm.put(O,b"\xA5"*0x44),budget=150)
    query=struct.unpack_from("<4i",rect,0x34)
    need(query==math_rect(r) and rect[:0x34]==b"\xA5"*0x34,"native RD extent/rectangle")
    w,v=F["run"](b"",*S.WORLD,dict(r4=O),32,budget=150)
    lib=make()
    class Traversal(type(lib)):
        def read(self,addr,n):
            if S.G0<=addr and addr+n<=S.G1:
                need(all(addr+i in self.mem for i in range(n)),"native traversal scratch not initialized")
                return bytes(self.mem[addr+i] for i in range(n))
            return super().read(addr,n)
    vtree=Traversal(lib.rom);vtree.base=lib.base
    guard=b"\xC1"*8
    cap=500
    def setup(v):
        v.put(S.TABLE,b"".join(norm))
        v.put(S.QUERY,struct.pack("<4i",*query))
        v.put(S.DIRECTORY,u(S.TABLE))
        v.put(S.ROOT_BOUNDS,w)
        v.put(T+0x10,struct.pack("<6I",S.ROOT_BOUNDS,O,*S.TREE_CALLBACKS,cap))
        v.put(O+2*cap,guard)
    got,_=vtree.run(b"",entry=S.TREE[0],allowed=S.TREE,allowed_extra=S.TREE_EXTRA,
                       abi=dict(r4=2,r5=S.DIRECTORY,r6=rows,r7=S.QUERY),setup=setup,
                       budget=400000,output_size=2*cap+len(guard))
    c=vtree.regs()["r0"]
    need(c<=cap and got[-len(guard):]==guard,"tree output bounds")
    found=tuple(z for z, in struct.iter_unpack("<H",got[:2*c]))
    independent=S.preorder_hits(tuple(struct.unpack("<4i",i) for i in wire),query)
    need(found==independent,"native tree disagrees with independent geometry/heaping")
    return found,dict(catalogue_parcels=rows,mp0_rectangles_native=rows,
                 emitted_parcels=found,ordered_bytes_sha256=sha(got[:2*c]),
                 query_rect_sha256=sha(rect[0x34:0x44]),steps=vtree.steps)

def from_manifest(d):
    packs=d["parcels"]
    out={}
    for item in packs:
        p=item["parcel"]
        w=bytes.fromhex(item["wire_hex"])
        need(type(p) is int and p not in out and len(w)==item["rows"]*7
             and sha(w)==item["wire_sha256"],"S7 manifest malformed")
        out[p]=w
    return out

def read_graph(na,mp0,rd,proposed,reader):
    qty=get(mp0,86)
    need(set(proposed)<=set(range(qty)),"manifest parcel outside graph")
    need(len(rd)==get(rd,90)==94+60*get(rd,86),"author RD extent")
    sections={}
    for p in range(qty):
        raw=na.parcel(mp0,p)
        gd=reader.read(raw)
        wire,count=na.table(raw,7)
        need(wire==proposed.get(p,b""),"physical S7 differs from separately pinned manifest")
        need(not any(na.table(raw,i)[1] for i in (8,9)),"unexpected numeric addresses")
        records=tuple(struct.iter_unpack("<HBI",wire))
        need(len(records)==count and len(set(records))==count,"S7 row count or duplicates")
        need(all(tag==0 and 0<=e<min(len(gd["edges"]),4096) and 0<=o<get(rd,86)
                 for e,tag,o in records),"invalid typed S5/RD association")
        sections[p]=(raw,wire,records,gd)
    return sections

def positions(d,e):
    info=d["edges"][e]
    out=[]
    for foreign,ordinal in info["ends"]:
        out.append((d["secondary"] if foreign else d["coordinates"])[ordinal])
    return out

def append_stock(M,outprev,wire,normalized,p,rd,expected,cap):
    F=M[2];na=M[0];N,O,T=(F[i] for i in ("NODE","OUT","STACK"))
    old=len(outprev)//52
    c=len(expected)
    need(len(outprev)==52*old and old+c<cap,"collector count/capacity")
    A=b"\xA5"*12
    def setup(v):
        v.put(T+0x10,struct.pack("<III",O,old,cap-old))
        v.put(O,outprev)
        v.put(O+52*cap,A)
    out,vm=F["run"](normalized,*na.COLLECTORS[7],dict(r4=N,r5=len(wire)//7,r6=p<<12,r7=rd),
                   52*cap+len(A),setup=setup,allowed_extra=(na.LOOKUP,na.LEAF),
                   budget=len(wire)//7*120+1000)
    need(vm.regs()["r0"]==c and out[:len(outprev)]==outprev
         and out[-len(A):]==A and out[52*(old+c):52*cap]==bytes(52*(cap-old-c)),
         "collector emitted wrong count or clobbered buffers")
    for j,e in enumerate(expected,old):
        row=out[52*j:52*(j+1)]
        need(get(row)==(p<<12)|e and get(row,4)==rd
             and na.ranges(row[8:])==((3,3),((0,0),(0,0))),"collector native owner, key or range mismatch")
    return out[:52*(old+c)],vm.steps

def enrich(M,normed,candidates,start,g):
    F=M[2];N,O,T=(F[i] for i in ("NODE","OUT","STACK"))
    meta,chains,_=normed
    frame=0x18000000
    total=len(candidates)//52
    def setup(v):
        for address,buf in chains:v.put(address,buf)
        v.put(F["META"],meta)
        v.put(O,candidates+b"\xAD"*8)
        v.put(frame,bytes(0x20))
        v.put(frame+0x0c,u(O))
        v.put(frame+0x10,u(total+1))
        v.put(T+0x2c,u(F["META"]))
        v.put(T+0x3c,u(start))
    out,v=F["run"](b"",0x10009de,0x1000ab2,dict(r12=total,r14=frame,r10=0),
                   len(candidates)+8,stop=0x10008b6,setup=setup,budget=10000)
    need(out[:52*start]==candidates[:52*start] and out[-8:]==b"\xAD"*8,"edge endpoint writer overflow")
    for i in range(start,total):
        at=52*i
        need(out[at:at+28]==candidates[at:at+28],"endpoint stage rewrote identity")
        edge=get(out,at)&0xfff
        s,t=positions(g,edge)
        got=tuple(struct.unpack_from("<ii",out,at+28+12*j) for j in (0,1))
        need(got==(s,t),"native candidate endpoints differ from independent reader")
    return out[:-8],v.steps

def choose(M,candidates,q):
    F=M[2];N,O,T=(F[i] for i in ("NODE","OUT","STACK"))
    n=len(candidates)//52
    need(n>0 and 52*n==len(candidates),"candidate buffer")
    def setup(v):
        v.put(O,struct.pack("<IIII",0,999999,0,0xFEC0FFEE))
        v.put(T+0x14,struct.pack("<II",N,n))
        v.put(T+0x50,u(O+12))
    b,v=F["run"](candidates,0x101ea56,0x101eb92,dict(r8=q,r11=O+8,r12=O+4,r13=O),16,
                 stop=0x101eb94 if not q else 0x101eb82,setup=setup,budget=100*n+600)
    yn,upper,low,k=struct.unpack("<IIII",b)
    if q==0:
        need(yn==1 and k==get(candidates),"zero address chooser differs")
    else:
        need((yn,upper,low,k)==(0,999999,0,0xFEC0FFEE),"invented numeric match")
    return k,dict(query=q,exact=bool(yn),selected_key=key(k) if yn else None,steps=v.steps)

def trace_position(M,normed,raw,gd,row):
    F=M[2];N,O,T=(F[k] for k in ("NODE","OUT","STACK"))
    ke=get(row);i=ke&0xfff;fn=gd["edges"][i]
    g,n=fn["flags"],fn["length_word"]
    assert 0<n<2**31
    # Stock zero query bypasses numeric ranges and writes class 4.
    qbuf,v=F["run"](b"",0x101ebf8,0x101ec00,dict(r11=0,r12=O),4,stop=0x101ecf2)
    q=get(qbuf)
    need(q==4,"zero query class")
    _,d=F["run"](b"",0xffee0c,0xffee64,dict(r4=q),0,stop=0xffee66,
                 setup=lambda v:v.put(T+0x28,u(n)))
    offset=d.regs()["r4"]
    need(offset==n//2,"stored-length half offset")
    if g&0x8000:
        st,count,ext=struct.unpack_from("<HHH",raw,40)
        need(i<count and st+ext==len(raw),"S10 ordinal or extent")
        lo,hi=struct.unpack_from("<HH",raw,st+2*i)
        need(0<lo<hi<=ext and (hi-lo)%4==0,"S10 geometry")
        path,steps=F["vertices"](normed,i,2+(hi-lo)//4)
    else:
        path,steps=F["vertices"](normed,i,2)
    need(path[:12]+path[-12:]==row[28:52],"selected native record does not identify native geometry")
    lengths=F["chords"](path)
    # For two endpoints the real selector has no subdivision; otherwise use its native chord leaf.
    if len(lengths)==1:
        prior,pair=0,path
    else:
        _,_,prior,pair,_=F["choose"](path,lengths,offset,False)
    xy,w=F["G"]["native_wrapper_tail"](pair,prior,offset)
    return dict(edge=key(ke),query_zero_class=q,zero_class_native_steps=v.steps,stored_length=n,
                stored_length_is_sentinel=n==1,geometry_metric_chords=lengths,
                half_of_stored_length_used=offset,prior=prior,geometry_steps=steps,
                actual_vertex_count=len(path)//12,geometry_sha256=sha(path),
                point_is_first_vertex=xy[:8]==path[:8],native_xy_steps=w,
                point_slot=F["slot"](xy,0),native_live_position=False)

def original_no_number_control(M,mp0):
    na,_,F,reader=M
    p,rd_id=0,287008
    raw=na.parcel(mp0,p)
    wire,n=na.table(raw,7)
    target=[e for e,tag,i in struct.iter_unpack("<HBI",wire) if i==rd_id]
    need(len(target)==32 and target[0]==115,"original control row drift")
    N,O=(F["NODE"],F["OUT"])
    normalized,s7steps=na.normalize(F["make"],N,O,7,wire,n)
    candidates,steps=append_stock(M,b"",wire,normalized,p,rd_id,target,len(target)+1)
    graph=reader.read(raw)
    native=F["norm"](raw)
    candidates,enrich_steps=enrich(M,native,candidates,0,graph)
    _,selected=choose(M,candidates,0)
    point=trace_position(M,native,raw,graph,candidates[:52])
    need(point["stored_length"]==612 and point["half_of_stored_length_used"]==306
         and point["geometry_metric_chords"]==[283,46,281] and not point["point_is_first_vertex"],
         "stock control did not exhibit the real interior vertex behavior")
    return dict(parcel=p,rd=rd_id,candidates=len(target),selected=selected,point=point,
                s7_norm_steps=s7steps,collector_steps=steps,enrichment_steps=enrich_steps)

def run(a):
    na,so,F,reader=deps(a)
    M=(na,so,F,reader)
    mp0=pin(a.mp0,a.mp0_sha256)
    rd=pin(a.rd,a.rd_sha256)
    manifest=json.loads(pin(a.s7_manifest,a.s7_manifest_sha256))
    receipt=json.loads(pin(a.s7_container_receipt,a.receipt_sha256))
    # Cross-check publisher-independent pins and exact per-parcel bytes, not derived hashes alone.
    need(receipt["non_installable"] is True and receipt["release"]=="NO_GO"
         and receipt["native_accepted"] is False and manifest["installable"] is False
         and receipt["patched_mp0_sha256"]==a.mp0_sha256
         and receipt["s7_manifest_sha256"]==a.s7_manifest_sha256
         and receipt["rd_sha256"]==a.rd_sha256,"container report does not bind the inputs")
    need(manifest["graph_sha256"]==receipt["geometry_mp0_sha256"]
         and manifest["rd_sha256"]==a.rd_sha256,"fresh S7 provenance has mixed revisions")
    need(mp0.startswith(b"(*$SIEMENS&^)NO_GO"),"wrong published lab marker")
    physical=read_graph(na,mp0,rd,from_manifest(manifest),reader)
    names=[struct.unpack_from("<I",rd,94+i*60)[0]==0 and
           rd[118+i*60:154+i*60].split(b"\0",1)[0]==b"KOSMICHNA" for i in range(get(rd,86))]
    need(names.count(True)==1,"expected one Kharkiv street identity")
    rd_id=names.index(True)
    order,spatial=cover(M,mp0,rd[94+rd_id*60:154+rd_id*60])
    places={p:[e for e,_,i in x[2] if i==rd_id] for p,x in physical.items()}
    active={p for p,x in places.items() if x}
    need(active<=set(order) and len(active)>=2,"native street rectangle omitted live S7 parcel or missing control")
    cap=sum(len(v) for v in places.values())+1
    buf,batches,ready,trail=b"",{}, {}, []
    for p in order:
        raw,wire,_,g=physical[p]
        if not wire:
            trail.append(dict(parcel=p,physical_s7=0,matched_s7=0));continue
        # Feed complete, unchanged wire S7 to the exact native normalization leaf.
        # No host filtering on the input. Whole parcel normalization separately produces geometry.
        N,O=(F["NODE"],F["OUT"])
        desired,s7steps=na.normalize(F["make"],N,O,7,wire,len(wire)//7)
        clear=len(buf)//52
        interim,stocksteps=append_stock(M,buf,wire,desired,p,rd_id,places[p],cap)
        if places[p]:
            normed=F["norm"](raw)
            buf,epsteps=enrich(M,normed,interim,clear,g)
            batches[p]=buf[52*clear:]
            ready[p]=normed
            vm_steps=normed[2]
        else:
            need(interim==buf,"wrong ordinal admitted")
            epsteps=vm_steps=0
        trail.append(dict(parcel=p,physical_s7=len(wire)//7,matched_s7=len(places[p]),
                          s7_normalization_steps=s7steps,geometry_normalization_steps=vm_steps,
                          collector_steps=stocksteps,enrich_steps=epsteps))
    need(len(buf)==52*(cap-1),"native candidates incomplete")
    present=[(p<<12)|e for p in order for e in places[p]]
    need([get(buf,i) for i in range(0,len(buf),52)]==present,"cumulative order mismatch")
    k,selected=choose(M,buf,0)
    _,num=choose(M,buf,125)
    reverse=b"".join(batches[p] for p in reversed(order) if p in batches)
    kr,rev=choose(M,reverse,0)
    need(k!=kr,"control did not distinguish street order")
    p=k>>12
    point=trace_position(M,ready[p],physical[p][0],physical[p][3],buf[:52])
    return dict(scope="isolated stock spatial traversal, parcel S7 normalization/collection/enrichment, zero-number choice, class, geometry & slot; no live provider or destination",
                s7_mp0_sha256=a.mp0_sha256,rd_sha256=a.rd_sha256,manifest_pin=a.s7_manifest_sha256,
                s7_container_receipt_sha256=a.receipt_sha256,rd=rd_id,spatial=spatial,
                full_physical_s7_records=sum(len(x[2]) for x in physical.values()),
                matched_s7=len(present),native_candidate_keys=[key(n) for n in present],
                candidate_sha256=sha(buf),native_parcel_stages=trail,
                selected=selected,candidate_125_negative=num,reversed_host_parcel_order=rev,
                actual_native_geometry_to_slot=point,
                original_bnl_real_length_control=original_no_number_control(M,F["mp"]),
                provider_opened=False,CoLocation=False,SetDestination=False,release="NO_GO")

if __name__=="__main__":
    print(json.dumps(run(cli()),sort_keys=True,indent=2))

