"""H24 lane 5: original Oude Delft curved-edge leaves, without a provider or OS shim."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

P=argparse.ArgumentParser(description=__doc__)
P.add_argument("mp0",type=Path); P.add_argument("modules",type=Path)
P.add_argument("vm",type=Path); P.add_argument("--h23",type=Path,
    default=Path(__file__).resolve().parent.parent/"h23_process"/"native_address.py")
a=P.parse_args()
H23_SHA="b56af6203885fe282171f9c0044379b384b4214bf77d1e1d5a5a597c5792171f"
from hashlib import sha256
def digest(b):return sha256(b).hexdigest()
assert digest(a.h23.read_bytes())==H23_SHA
spec=importlib.util.spec_from_file_location("pinned_h23_address",a.h23)
h23=importlib.util.module_from_spec(spec);spec.loader.exec_module(h23)
mp=h23.pin(a.mp0,h23.MP0_SHA)
base_factory,NODE,OUT,STACK=h23.vm_factory(a.modules,a.vm)
extra=((0x10d7000,h23.pin(a.modules/"NavigationRem.dll"/"section_2.bin",
       "f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3")),
       (0x1fa1000,h23.pin(a.modules/"coredll.dll"/"section_0.bin",
       "9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f")),)
base=type(base_factory()).__mro__[1]
class Lab(base):
    def read(self,address,size):
        for lo,data in extra:
            if lo<=address<=lo+len(data)-size:return data[address-lo:address-lo+size]
        return super().read(address,size)
nav=base_factory().rom
def make():
    obj=Lab(nav);obj.base=0xfd1000;return obj
def run(source,lo,hi,abi,n,*,stop=None,setup=None,allowed_extra=(),budget=1500):
    v=make()
    kw={} if stop is None else {"stop_at":stop}
    result,_=v.run(source,entry=lo,allowed=(lo,hi),abi=abi,output_size=n,setup=setup,
                   budget=budget,allowed_extra=allowed_extra,**kw)
    return result,v
def U(x):return struct.pack("<I",x)
def I(x):return struct.pack("<i",x)
def f32(x):return struct.unpack("<f",struct.pack("<f",x))[0]
def points(b):return [struct.unpack_from("<ii",b,i) for i in range(0,len(b),12)]
METRIC=((0x103b53c,0x103b6ba),(0x106b420,0x106b472),(0x10b3bcc,0x10b3bd2),
        (0x1fbd98c,0x1fbdcec),(0xff8910,0xff8916),(0x1fbf638,0x1fbf6d2))

def decode_nodes(raw):
    a,n,b=struct.unpack_from("<HHH",raw,0)
    wire=raw[a:b]; host=[]; cursor=0
    while cursor<len(wire):
        k,x,y=struct.unpack_from("<Hii",wire,cursor);cursor+=10
        host.append((x,y))
        for _ in range(k):
            dx,dy=struct.unpack_from("<Hh",wire,cursor);cursor+=4
            x+=dx;y+=dy;host.append((x,y))
    assert len(host)==n and cursor==len(wire)
    s0,_=run(wire,0x104d6f0,0x104d7e2,dict(r4=OUT,r5=n,r6=NODE),12*n,budget=40*n+300)
    assert points(s0)==host
    a,n,b=struct.unpack_from("<HHH",raw,4)
    assert b-a==3*n
    tagged,_=run(raw[a:b],0x104d7e4,0x104d844,dict(r4=OUT,r5=n,r6=NODE),len(s0),
                 setup=lambda v:v.put(OUT,s0),budget=25*n+100)
    assert points(tagged)==host
    return tagged

def s10(raw,edge):
    off,num,last=struct.unpack_from("<HHH",raw,20)
    assert last-off==num*14 and 0<=edge<num
    w=raw[off+edge*14:off+(edge+1)*14]
    flags,_,ia,ib,length=struct.unpack("<HIHHI",w)
    assert flags&0x8000 and not flags&0x3000 and length>0
    norm,_=run(w,0x104d8a0,0x104d97a,dict(r4=OUT,r5=1,r6=NODE),16)
    assert struct.unpack_from("<I",norm,12)[0]==length
    at,count,n=struct.unpack_from("<HHH",raw,40)
    tail=raw[at:];assert len(tail)==n
    mask=[bool(struct.unpack_from("<H",raw,off+i*14)[0]&0x8000) for i in range(num)]
    assert sum(mask)==count
    offs=struct.unpack_from("<"+"H"*(count+1),tail)
    assert offs[0]==2*(count+1) and offs[-1]==n and all(y>=x and (y-x)%4==0 for x,y in zip(offs,offs[1:]))
    slot=sum(mask[:edge]); x,y=offs[slot:slot+2]
    return ia,ib,length,tail[x:y],w

def expand_shape(a,b,d):
    n=len(d)//4;assert n>0
    x,y=struct.unpack_from("<ii",a);oracle=[]
    for dx,dy in struct.iter_unpack("<hh",d):
        x+=dx;y+=dy;oracle.append((x,y))
    # Actual wire deltas and an actual stock-decoded S0 vertex only; no
    # provider handle, provider object, allocator or invented status.
    out,v=run(a+d,0x1060736,0x106076e,
        dict(r4=1,r6=NODE,r8=n+1,r9=n,r11=NODE+12,r12=1,r13=3),12*(n+2),
        stop=0x1060770,setup=lambda v:(v.put(STACK+0x38,U(OUT)),v.put(OUT,a+bytes(12*n)+b)))
    assert points(out)[1:-1]==oracle and out[:12]==a and out[-12:]==b
    return out,v.steps

def chords(line):
    out=[]
    for i in range(0,len(line)-12,12):
        _,v=run(line[i:i+24],*METRIC[0],dict(r4=NODE,r5=NODE+12),0,allowed_extra=METRIC[1:])
        d=v.regs()["r0"];assert 0<d<2**31, (i,d,points(line));out.append(d)
    return out

def select(line,lengths,offset,reverse):
    n=len(lengths)+1
    # Start after allocation/expansion. The output buffer is caller-owned
    # scratch, and only the selected-chord outputs are observed.
    def setup(v):
        v.put(STACK+0x10,I(-1 if reverse else 1));v.put(STACK+0x3c,U(offset))
        v.put(STACK+0x44,U(OUT+4));v.put(OUT,bytes([0xA5])*64)
    out,v=run(line,0x101f34a,0x101f3dc,
        dict(r8=OUT,r9=OUT+8,r10=NODE,r11=n,r12=n-1,r13=n-1 if reverse else 1),64,
        stop=0x101f3de,setup=setup,allowed_extra=METRIC,budget=n*1200)
    sum_before=0
    for k,j in enumerate(range(n-2,-1,-1) if reverse else range(n-1)):
        if k==n-2 or offset<=sum_before+lengths[j]:break
        sum_before+=lengths[j]
    assert struct.unpack_from("<II",out)==(k,sum_before)
    assert out[36:60]==line[j*12:j*12+24]
    s=-1515870811
    assert struct.unpack_from("<ii",out,8+0x14)==(-3 if j else s,-3 if j<n-2 else s)
    assert out[8:8+0x14]==bytes([0xA5])*0x14 and out[60:]==bytes([0xA5])*4
    return j,k,sum_before,out[36:60],v.steps

def native_wrapper_tail(pair,prior,offset):
    # Exact post-101F2B8 stack operands that 0xFFEE82 consumed in the full caller:
    # prior measured by the preceding independent stock leaf, then both real vertices.
    # Enter AFTER the status branch, rather than passing a made-up success value.
    assert len(pair)==24 and 0<=prior<=offset
    def setup(vm):
        vm.put(STACK+0x18,U(prior));vm.put(STACK+0x70,pair)
    xy,v=run(b"",0xffee8c,0xffeea2,dict(r9=offset,r10=OUT),12,stop=0xffeedc,
             allowed_extra=((0x101f510,0x101f628),*METRIC),setup=setup)
    assert v.regs()["r0"]==0
    return xy,v.steps

def interp_clamp(pair,width,r):
    xy,v=run(pair,0x101f510,0x101f628,dict(r4=NODE,r5=NODE+12,r6=r,r7=OUT),12,
              allowed_extra=METRIC)
    assert v.regs()["r0"]==0
    f=f32(r/max(width,r))
    expected=tuple(int(f32(f32(x)+f32(f32(y-x)*f))+.5) for x,y in zip(*points(pair)))
    assert points(xy)==[expected] and xy[8:10]==pair[8:10]
    return xy,v.steps

B=h23.parcel(mp,5527)
S0=decode_nodes(B)
s8,c8=h23.table(B,8)
prior=None
for sec in (7,8):
    bank,n=h23.table(B,sec)
    nbank,_=h23.normalize(make,NODE,OUT,sec,bank,n)
    _,prior=h23.collect(make,NODE,OUT,STACK,5527,357959,sec,nbank,bank,n,initial=prior)
picker,relations=prior
assert len(picker)==24*52

def stock_choose(house):
    def setup(v):
        v.put(OUT,struct.pack("<IIII",0,999999,0,0xFEC0FFEE))
        v.put(STACK+0x14,struct.pack("<II",NODE,len(picker)//52))
        v.put(STACK+0x50,U(OUT+12))
    chosen,v=run(picker,0x101ea56,0x101eb92,dict(r8=house,r11=OUT+8,r12=OUT+4,r13=OUT),
                 16,stop=0x101eb94,setup=setup,budget=1800)
    exact,_,_,key=struct.unpack("<IIII",chosen)
    viable=[k for k,(modes,ranges) in relations.items() if
            any((m==2 or (m<2 and house%2==m)) and min(start,end)<=house<=max(start,end)
                for m,(start,end) in zip(modes,ranges))]
    assert exact==1 and viable and key==viable[0]
    return key&4095, [i&4095 for i in viable],v.steps

cases=[]
for row,edge,house in ((15,18,20),(20,27,58),(43,58,160),(46,65,201),(59,79,208)):
    chosen,eligible,chooser_steps=stock_choose(house)
    assert chosen==edge and eligible==[edge]
    wire=s8[row*11:(row+1)*11];assert h23.split(wire)==(edge,0,357959)
    normal,_=h23.normalize(make,NODE,OUT,8,wire,1)
    read=h23.decode(make,NODE,OUT,8,normal,wire)
    [side]=[j for j,m in enumerate(read["selectors"]) if m!=3]
    start,end=read["ranges"][side];mode=read["selectors"][side]
    assert min(start,end)<house<max(start,end) and mode==house%2
    vout,v=run(b"",0x101ec84,0x101ece8,dict(r8=end-start,r9=start,r11=house,r12=OUT),4,
             stop=0x101ecea,allowed_extra=METRIC[2:4])
    q=struct.unpack("<I",vout)[0]
    assert q==int(6*(house-start)/(end-start)+.5)+1 and 1<q<7
    ia,ib,length,delta,edge_wire=s10(B,edge)
    _,v=run(b"",0xffee0c,0xffee64,dict(r4=q),0,stop=0xffee66,
            setup=lambda v:v.put(STACK+0x28,U(length)))
    of=v.regs()["r4"];assert of==(q-1)*length//6
    line,native_expand_steps=expand_shape(S0[12*ia:12*(ia+1)],S0[12*ib:12*(ib+1)],delta)
    lens=chords(line)
    j,k,c,pair,selector_steps=select(line,lens,of,False)
    result,xy_steps=interp_clamp(pair,lens[j],of-c)
    wrapped,wrapper_steps=native_wrapper_tail(pair,c,of)
    assert wrapped==result
    baseline_xy,_=interp_clamp(line[:12]+line[-12:],chords(line[:12]+line[-12:])[0],of)
    wrong_residual,_=interp_clamp(pair,lens[j],of)
    assert (wrong_residual!=result)==bool(c)
    hits=[]
    for reverse in (False,True):
        cum=0; shifted=lens[::-1] if reverse else lens
        for step,w in enumerate(shifted[:-1]):
            cum+=w
            before,at,after=(select(line,lens,p,reverse)[:3] for p in (cum-1,cum,cum+1))
            assert before[1]==at[1]==step and after[1]==step+1 and after[2]==cum
            hits.append(dict(reverse=reverse,boundary=cum,chord_before=before[0],chord_at=at[0],chord_after=after[0]))
    cases.append(dict(row=row,edge=edge,house=house,native_chosen_s5=chosen,local_exact_eligible_s5=eligible,native_chooser_steps=chooser_steps,side_index=side,range_class=q,length=length,
        input_sha256=digest(wire+edge_wire+delta),interior_vertices=len(delta)//4,geometry_sha256=digest(line),
        chord_words=lens,offset=of,chord_index=j,walk_index=k,prior_distance=c,
        xy_sha256=digest(result[:10]),different_from_endpoint_chord=result[:8]!=baseline_xy[:8],
        passing_full_distance_is_wrong=wrong_residual[:8]!=result[:8],boundaries=hits,
        native_steps=[native_expand_steps,selector_steps,xy_steps,wrapper_steps]))
assert any(i["different_from_endpoint_chord"] and i["chord_index"]>0 for i in cases)
print(json.dumps(dict(scope="stock isolated one-parcel chooser / S10 delta / curved chord selection / legacy XY leaves; no provider acquisition, CoLocation or SetDestination",
                      chooser_candidates=24,chooser_input_sha256=digest(picker),
                      mp0_sha256=digest(mp),h23_dependency_sha256=H23_SHA,parcel=5527,rd=357959,
                      selection_input="forward matches 0xffee7e call; reverse only direct selector probes",
                      cases=cases,provider=False,native_destination=False),sort_keys=True,indent=2))
