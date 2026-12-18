"""H25: genuine normalized MP0 input, S10 selection and positional slot leaves.
No provider result, kernel service, CoLocation or destination is substituted.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

P=argparse.ArgumentParser(description=__doc__)
P.add_argument("mp0",type=Path)
P.add_argument("modules",type=Path)
P.add_argument("vm",type=Path)
P.add_argument("--h24",type=Path,default=Path(__file__).resolve().parent.parent/"h24_process"/"internal_geometry.py")
P.add_argument("--author",type=Path)
P.add_argument("--author-crosswalk",type=Path)
P.add_argument("--census",type=Path,nargs="*")
a=P.parse_args()
pin=lambda b:hashlib.sha256(b).hexdigest()
source=a.h24.read_bytes()
assert pin(source)=="f0a3cf86d3ddca961778eb326af675fd619a5647778dc1c264b08478ace52bce"
# Reuse the exact reviewed helper definitions, but not H24's older control addresses.
prefix,marker,_=source.partition(b"\nB=h23.parcel")
assert marker
G={"__file__":str(a.h24)}
argv=sys.argv
sys.argv=[str(a.h24),str(a.mp0),str(a.modules),str(a.vm)]
try:exec(compile(prefix,str(a.h24),"exec"),G)
finally:sys.argv=argv
h=G["h23"];mp=G["mp"];run=G["run"];make=G["make"];M=G["METRIC"]
NODE,OUT,STACK=(G[k] for k in ("NODE","OUT","STACK"))
U=G["U"]; xy=G["points"];chords=G["chords"];choose=G["select"]
META=0x14000000
GEOM=0x15000000
ADDR=0x16000000
PTR=0x17000000
USED=((0x104d3f8,0x104d40c),(0x104d6f0,0x104dbe4),(0xff87cc,0xff87d2),
      (0x1fcb2a4,0x1fcb436))
def p16(b,i):return struct.unpack_from("<H",b,i)[0]
def p32(b,i):return struct.unpack_from("<I",b,i)[0]
def norm(raw):
    # No cache reference or provider exists: destination is caller-owned writable scratch.
    def setup(v):
        v.put(OUT,bytes(0x78))
        v.put(OUT+0x64,U(GEOM))
        v.put(OUT+0x6c,U(ADDR))
        v.put(GEOM,bytes(300000))
        v.put(ADDR,bytes(100000))
        v.put(STACK+0x10,U(0))
    meta,v=run(raw,0x104dbe8,0x104de88,dict(r4=OUT,r5=NODE,r6=NODE,r7=8),
               0x78,setup=setup,allowed_extra=USED,budget=18*len(raw)+10000)
    assert v.regs()["r0"]==0
    at,n,extent=struct.unpack_from("<HHH",raw,40)
    assert p32(meta,0x60)==n
    if n:
        assert v.read(p32(meta,0x5c),extent)==raw[at:at+extent]
    sizes=(p32(meta,0x20)*12,p32(meta,0x28)*12,p32(meta,0x30)*10,
           p32(meta,0x38)*16,extent)
    chains=tuple((p32(meta,sec),v.read(p32(meta,sec),n)) for sec,n in
                 zip((0x1c,0x24,0x2c,0x34,0x5c),sizes) if n)
    return meta,chains,v.steps

def vertices(normed,edge,need):
    meta,chains,_=normed
    def setup(v):
        for p,b in chains:v.put(p,b)
        v.put(META,meta)
        v.put(STACK+0x10,U(META))
        v.put(STACK+0x38,U(OUT))
    # Begin after the provider status branch. Skip no check inside shape consumer.
    data,v=run(b"",0x106066a,0x10607de,dict(r9=edge,r13=3,r8=need),need*12,
               stop=0x10607e0,setup=setup,budget=18000)
    assert v.regs()["r0"]==need
    return data,v.steps

def selector_result(q,endpoints):
    assert q in (1,7) and len(endpoints)==24
    def setup(v):
        v.put(STACK+0x3c,endpoints[:12])
        v.put(STACK+0x48,endpoints[12:])
        v.put(NODE+2,struct.pack("<H",q))
    # Standalone post-provider branch with true endpoint triples supplied by the preceding native run.
    out,v=run(bytes(12),0xffedd4,0xffee0a,dict(r8=NODE,r10=OUT),12,stop=0xffeedc,setup=setup)
    assert v.regs()["r0"]==0
    assert out==(endpoints[:12] if q==1 else endpoints[12:])
    return out,v.steps

def slot(triple,i):
    # Bare 12-byte coordinate-slot storage ABI. No live LocationComposer/COM instance claimed.
    capacity=3
    data=bytearray(b"\x93"*0x850)
    data[0x78c:0x790]=U(capacity)
    expected=bytearray(data)
    at=0x7f0+(i if 0<=i<capacity else 0)*12
    signed_tag=struct.unpack_from("<h",triple,8)[0]
    expected[at:at+12]=triple[:8]+struct.pack("<i",signed_tag)
    def setup(v):
        v.put(OUT,data)
        v.put(PTR+0x18,U(OUT))
        v.put(STACK+0x20,triple)
    got,v=run(b"",0xfeac82,0xfeac92,dict(r8=PTR,r10=i),len(data),stop=0xfeac94,
               setup=setup,allowed_extra=((0xff4ae0,0xff4b14),))
    assert got==expected
    steps=[v.steps]
    vals=[]
    for lo,hi in ((0xff4b84,0xff4ba6),(0xff4ba8,0xff4bcc),(0xff4bd0,0xff4bf4)):
        _,vm=run(got,lo,hi,dict(r4=NODE,r5=i),0)
        vals.append(vm.regs()["r0"])
        steps.append(vm.steps)
    if 0<=i<capacity:
        assert tuple(vals)==struct.unpack_from("<III",got,at)
    else:assert vals==[0,0,0]  # invalid writes go to 0 but invalid getters return zero, not slot 0.
    return {"index":i,"written_offset":at,"exact_12_byte_write_sha256":pin(got[at:at+12]),
            "invalid_read_zero":not 0<=i<capacity,"stock_steps":steps}

def read_case(p,s,i,number):
    raw=h.parcel(mp,p)
    table,n=h.table(raw,s)
    w=h.FORMATS[s][0]
    row=table[i*w:(i+1)*w]
    edge,tag,rd=h.split(row)
    assert not tag and rd!=357959
    normal,_=h.normalize(make,NODE,OUT,s,row,1)
    read=h.decode(make,NODE,OUT,s,normal,row)
    modes=read["selectors"]
    candidates=[(side,x,y) for side,(m,(x,y)) in enumerate(zip(modes,read["ranges"]))
          if (m==2 or (m<2 and number%2==m)) and min(x,y)<number<max(x,y)]
    [(side,x,y)]=candidates
    inp=dict(r8=(y-x)&0xffffffff,r9=x,r11=number,r12=OUT)
    qbuf,v=run(b"",0x101ec84,0x101ece8,inp,4,stop=0x101ecea,allowed_extra=M[2:4])
    q=p32(qbuf,0)
    assert q==int(6*(number-x)/(y-x)+.5)+1 and 1<q<7
    a,b,ln,d,w=G["s10"](raw,edge)
    st=norm(raw)
    line,ns=vertices(st,edge,2+len(d)//4)
    # Second result expands the separately read genuine local endpoints + wire deltas.
    S0=G["decode_nodes"](raw)
    other,_=G["expand_shape"](S0[12*a:12*(a+1)],S0[12*b:12*(b+1)],d)
    assert line==other
    lens=chords(line)
    _,o=run(b"",0xffee0c,0xffee64,dict(r4=q),0,stop=0xffee66,
            setup=lambda v:v.put(STACK+0x28,U(ln)))
    off=o.regs()["r4"]
    assert off==(q-1)*ln//6
    j,k,prior,pair,steps=choose(line,lens,off,False)
    point,ws=G["native_wrapper_tail"](pair,prior,off)
    expect,_=G["interp_clamp"](pair,lens[j],off-prior)
    assert point==expect
    neg=[]
    for qx in (1,7):
        end,es=selector_result(qx,line[:12]+line[-12:])
        neg.append(dict(q=qx,steps=es,endpoint_sha256=pin(end)))
    return dict(parcel=p,section=s,row=i,rd=rd,s5=edge,query=number,selector_index=side,
                mode=modes[side],signed_delta=y-x,q=q,length=ln,geometry_vertices=len(line)//12,
                slice_model_sha256=pin(line),shape_steps=ns,normalize_steps=st[2],available_chords=lens,
                selected_chord=j,accumulated_offset=off,prior=prior,local_offset=off-prior,
                native_select_steps=steps,native_xy_steps=ws,endpoint_branches=neg,
                before_slot_sha256=pin(point[:8]+struct.pack("<i",struct.unpack_from("<h",point,8)[0])),
                slots=[slot(point,k) for k in (0,2,-1,3)])

def census(files):
    pins={"BNLZ.MP0":h.MP0_SHA,
         "CEZ.MP0":"a5ec5f9b24f1dc647bc199bd08d8d0ada75623a26ce367aeb406d718a4fe9736",
         "SCZ.MP0":"d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a"}
    result={}
    for f in files:
        data=h.pin(f,pins[f.name])
        n=p32(data,86)
        edges=curves=with_curves=0
        for j in range(n):
            raw=h.parcel(data,j)
            off,num,last=struct.unpack_from("<HHH",raw,20)
            at,count,extent=struct.unpack_from("<HHH",raw,40)
            assert last-off==14*num and at+extent==len(raw)
            for i in range(num):
                assert bool(p16(raw,off+14*i)&0x8000)==(i<count)
            if count:
                offsets=struct.unpack_from("<"+"H"*(count+1),raw,at)
                assert offsets[0]==2*(count+1) and offsets[-1]==extent
                assert all(y>x and (y-x)%4==0 for x,y in zip(offsets,offsets[1:]))
            else:assert extent==2 and p16(raw,at)==2
            edges+=num;curves+=count;with_curves+=bool(count)
        assert f.name not in result
        result[f.name]=dict(sha256=pins[f.name],parcels=n,s5=edges,curves=curves,with_curves=with_curves)
    return result

def author(mpfile,ledgerfile):
    author_sha="87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"
    ledger_sha="b5c33848cc1284677ed8aa92a865cf809724907443210173f219526c00eb822f"
    data=h.pin(mpfile,author_sha)
    ledger=json.loads(h.pin(ledgerfile,ledger_sha))
    kos=[v for v in ledger["records"] if any(c[:2]==[19,24] for c in v[-1])]
    assert len(kos)==1 and len(kos[0][-1])==1
    reciprocal=next(v for v in ledger["records"] if [c[:2] for c in v[-1]]==[[69,173],[70,263]])
    assert reciprocal[5][0]!=reciprocal[6][0]
    def shape(case):
        p,e,u,v=case
        raw=h.parcel(data,p)
        off,n=struct.unpack_from("<HH",raw,20)
        assert e<n and all(p16(raw,4*s+2)==0 for s in (7,8,9,10))
        flags,_,ia,ib,length=struct.unpack_from("<HIHHI",raw,off+e*14)
        assert not flags&0x8000 and length==1  # H6 sentinel only, NOT measured distance.
        assert u==[bool(flags&0x1000),ia] and v==[bool(flags&0x2000),ib]
        st=norm(raw)
        line,ns=vertices(st,e,2)
        # independent host S0/S2. The author format currently uses 10-byte singleton records;
        # no fabricated length, range, anchor, or fake system/provider answer.
        def point(f,n):
            sec=2 if f else 0
            pos,count,end=struct.unpack_from("<HHH",raw,4*sec)
            coords=[]
            while pos<end:
                k,x,y=struct.unpack_from("<Hii",raw,pos)
                pos+=10
                coords.append((x,y))
                for _ in range(k):
                    dx,dy=struct.unpack_from("<hh" if f else "<Hh",raw,pos)
                    pos+=4
                    x+=dx;y+=dy;coords.append((x,y))
            assert pos==end and len(coords)==count and n<count
            return coords[n]
        assert xy(line)==[point(*u),point(*v)]
        return line,dict(key="0x%08x"%((p<<12)|e),s2_endpoint_flags=[u[0],v[0]],
                         geometry_sha256=pin(line),shape_steps=ns,normalize_steps=st[2],
                         physical_distance=False)
    main,rec=shape(kos[0][-1][0])
    l,r=(shape(c) for c in reciprocal[-1])
    assert (l[0]==r[0]) and [i["s2_endpoint_flags"] for i in (l[1],r[1])]==[[False,True],[True,False]]
    # A true stock-produced vertex enters the isolated slot, not a house-number result.
    rec["geometry_only_start_slot"]=slot(main[:12],0)
    return dict(mp0_sha256=author_sha,ledger_sha256=ledger_sha,kosmichna=rec,
                reciprocal=[l[1],r[1]],reciprocal_ordered_native_triples_equal=True,
                authored_house_point=False,author_geometry_only=True)


cases=[read_case(*c) for c in ((0,8,1,3827),(0,8,11,846),(1,8,72,19),(1,8,145,11),(76,9,0,451),(93,9,0,449))]
print(json.dumps(dict(version="H25",scope="isolated stock MP0 buffer normalizer/geometry tail/position slot; no filesystem, provider, COM, DB CoLocation, SetDestination or route",
       mp0_sha256=pin(mp),cases=cases,census=census(a.census) if a.census else {},
       author=author(a.author,a.author_crosswalk) if a.author and a.author_crosswalk else None),sort_keys=True,indent=2))

