"""Stock isolated S8 normalization, numerical decode, and side/range decision."""
import hashlib,sys,json,struct
from pathlib import Path
from ncdr_mac.native_container import parts,inflate
from s4_field_291 import VM,NODE,OUT
sha=lambda b:hashlib.sha256(b).hexdigest()
nav,mp=(Path(f).read_bytes() for f in sys.argv[1:])
assert sha(nav)=='91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'
assert sha(mp)=='5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'
assert sha(Path(sys.modules[VM.__module__].__file__).read_bytes())=='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
_,rows,_,blocks=parts(mp)
def call(src,entry,hi,abi,n,**kw):
    v=VM(nav);v.base=0xfd1000
    out,_=v.run(src,entry=entry,allowed=(entry,hi),abi=abi,output_size=n,budget=400,**kw)
    return out,v.steps
def wire(parcel,i):
    r,b=rows[parcel],blocks[parcel]
    d=b if r[5]==r[6] else inflate(b,r[5]);at,n,end=struct.unpack_from('<HHH',d,32)
    assert 0<=i<n and end-at==11*n and end<=len(d)
    return d[at+11*i:at+11*(i+1)]
def decode(w):
    r,z=call(w,0x104da98,0x104db42,dict(r4=OUT,r5=1,r6=NODE),12)
    assert r[:3]+r[4:]==w
    out,t=call(r,0x10002e8,0x100044e,dict(r4=NODE,r5=2,r6=OUT),20)
    u=struct.unpack_from('<I',w,7)[0];h=(u>>16)|(((u>>4)&3)<<16)
    d=((u>>8)&255)|(((u>>6)&3)<<8);d-=1024 if d&512 else 0
    sels=(u>>2&3,u&3);ep=[]
    for s in sels:
        k=h+int(s<2 and s!=h%2);ep.extend((0,0) if s==3 else (k,k+d))
    assert tuple(out[:2])==sels and struct.unpack_from('<4i',out,4)==tuple(ep)
    return out,[z,t]
def select(dec,side,q):
    out,t=call(bytes(8)+dec+bytes(24),0x101ea96,0x101eb68,
        dict(r3=NODE+12+8*side,r6=NODE,r8=q,r9=side,r11=OUT+8,r12=OUT+4,r13=OUT),12,
        stop_at=0x101eb6a,setup=lambda v:v.put(OUT,struct.pack('<III',0,999999,0)))
    s=dec[side];lo,hi=sorted(struct.unpack_from('<2i',dec,4+8*side));ok=s==2 or (s<2 and q%2==s)
    e=(int(ok and lo<=q<=hi),lo if ok and q<lo else 999999,hi if ok and q>hi else 0)
    assert struct.unpack('<III',out)==e
    return dict(selector=s,steps=t,result='skip_selector3' if s==3 else 'skip_parity' if not ok else 'exact' if e[0] else 'higher_boundary' if e[1]!=999999 else 'lower_boundary')
rowspec={'selector_0':(0,0),'selector_1':(0,14),'selector_2':(0,1),
         'selector_3_skip':(0,0),'negative_delta':(0,0),
         'parity_adjustment':(1,101),'extended_anchor_18_bit':(6604,462)}
result={}
for label,(p,i) in rowspec.items():
    w=wire(p,i);out,trace=decode(w)
    j=[s for s in (0,1) if out[s]==(3 if label=='selector_3_skip' else 0 if label in ('selector_0','negative_delta') else 1 if label in ('selector_1','parity_adjustment') else 2)][0]
    s=out[j];lo,hi=sorted(struct.unpack_from('<2i',out,4+8*j));q=lo+1
    if s<2 and q%2!=s:q+=1
    d=1 if s==2 else 2
    probes=[17] if s==3 else [q,q+1,q-4-((q-lo)//2)*2,q+((hi-q)//d+1)*d]
    result[label]=dict(parcel=p,row=i,wire_sha256=sha(w),normalize_decode_steps=trace,decision=[select(out,j,q) for q in probes])
navpath=Path(sys.argv[1]); cpath=navpath.parent.parent/'coredll.dll'/'section_0.bin'
extra=((0x10d7000,(navpath.parent/'section_2.bin').read_bytes(),'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3'),
       (0x1fa1000,cpath.read_bytes(),'9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'))
for _,b,p in extra:assert sha(b)==p
class InterpVM(VM):
    def read(self,a,n):
        for base,b,_ in extra:
            if base<=a<=base+len(b)-n:return b[a-base:a-base+n]
        return super().read(a,n)
def interp(start,stop,q):
    assert stop!=start and min(start,stop)<=q<=max(start,stop)
    v=InterpVM(nav);v.base=0xfd1000
    v.run(b'',entry=0x101ec84,stop_at=0x101ecea,allowed=(0x101ec84,0x101ece8),
          allowed_extra=((0x10b3bcc,0x10b3bd2),(0x1fbd98c,0x1fbdcec)),
          abi=dict(r8=stop-start,r9=start,r11=q,r12=OUT),budget=300,output_size=4)
    k=struct.unpack('<I',v.read(OUT,4))[0]
    assert k==int(6*(q-start)/(stop-start)+.5)+1
    return dict(value=k,steps=v.steps)

from s4_field_291 import STACK
def stock_distance(raw,idx,cls):
    assert 2<=cls<=6
    o,n,e=struct.unpack_from('<HHH',raw,20)
    assert o+14*n==e and 0<=idx<n
    wire=raw[o+14*idx:o+14*(idx+1)]
    edge,t=call(wire,0x104d8a0,0x104d97a,dict(r4=OUT,r5=1,r6=NODE),16)
    length=struct.unpack_from('<I',edge,12)[0]
    assert length==struct.unpack_from('<I',wire,10)[0] and length>0
    v=VM(nav);v.base=0xfd1000
    src=bytes(52)+struct.pack('<I',NODE+56)+edge
    v.run(src,entry=0x101b428,allowed=(0x101b428,0x101b44e),abi=dict(r4=NODE,r5=0),budget=60)
    assert v.regs()['r0']==length
    x=VM(nav);x.base=0xfd1000
    x.run(b'',entry=0xffee0c,stop_at=0xffee66,allowed=(0xffee0c,0xffee64),abi=dict(r4=cls),
          setup=lambda v:v.put(STACK+0x28,struct.pack('<I',length)),budget=80)
    got=x.regs()['r4'];assert got==(cls-1)*length//6
    return dict(native_length_word=length,native_offset_word=got,steps=[t,v.steps,x.steps])

delft=[]
for i in (307,315):
    w=wire(5527,i); ed,tag,rd,_=struct.unpack('<HBII',w)
    assert rd==357959 and ed in (335,345) and tag==0
    out,trace=decode(w);[j]=[s for s in (0,1) if out[s]!=3];got=select(out,j,125);assert got['result']=='exact'
    start,stop=struct.unpack_from('<2i',out,4+8*j)
    classes={key:interp(start,stop,q) for key,q in (('start',start),('mid',(start+stop)//2),('125',125),('end',stop))}
    assert [classes[key]['value'] for key in ('start','mid','end')]==[1,4,7]
    parcel_row,z=rows[5527],blocks[5527]
    raw=z if parcel_row[5]==parcel_row[6] else inflate(z,parcel_row[5])
    distance=stock_distance(raw,ed,classes['125']['value'])
    delft.append(dict(parcel=5527,row=i,S5=ed,wire_sha256=sha(w),leaf=got,steps=trace,interpolation=classes,distance=distance))
assert [r['interpolation']['125']['value'] for r in delft]==[5,4]
assert [r['distance']['native_offset_word'] for r in delft]==[192,199]
print(json.dumps(dict(scope='isolated stock leaves, not address search or registration',mp0_sha256=sha(mp),cases=result,delft_125_two_eligible_rows=delft,native_accepted=False),indent=2,sort_keys=True))
