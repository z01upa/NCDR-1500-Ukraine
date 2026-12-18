"""Isolated numerical proof, not file-open or runtime acceptance.
Arguments: parcel ordinal, local edge index, H6 ZIP, OEM .text, p-code VM module dir.
The provider is not executed or spoofed. Host unpacks authorized H6 data.
"""
import hashlib,json,sys,struct,zipfile,zlib
from pathlib import Path
sys.path.insert(0,sys.argv[5])
vm_file=Path(sys.argv[5])/'s4_field_291.py'
if hashlib.sha256(vm_file.read_bytes()).hexdigest()!='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8':
    raise ValueError('wrong execution harness revision')
from s4_field_291 import VM,OUT,STACK,NODE,SENTINEL
rom=Path(sys.argv[4]).read_bytes()
assert hashlib.sha256(rom).hexdigest()=='91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'
mp=zipfile.ZipFile(sys.argv[3]).read('Roads.NON_DRIVABLE.mp0lab')
assert hashlib.sha256(mp).hexdigest()=='baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688'
b,e=map(int,sys.argv[1:3])
assert 0<=b<struct.unpack_from('<H',mp,112)[0]
off,raw,pck=struct.unpack_from('<IHH',mp,114+24*b+16)
assert 0<pck<=len(mp)-off
p=mp[off:off+pck]; p=zlib.decompress(p) if pck!=raw else p
assert len(p)==raw
sec=[struct.unpack_from('<HH',p,4*i) for i in range(11)]
def decode(entry,chunk,n,size,prefix=None):
 v=VM(rom); v.base=0xfd1000
 data,_=v.run(chunk,entry=entry,allowed=(0x104d6f0,0x104d97a),budget=700000,output_size=size,
  abi={'r4':OUT,'r5':n,'r6':NODE},setup=lambda x:x.put(OUT,prefix or bytes(size)))
 return data
n0,n2,n5=sec[0][1],sec[2][1],sec[5][1]
def nodes(i):
 o,n=sec[i]; t,k=sec[i+1]
 return decode(0x104d7e4,p[t:t+3*k],k,12*n,decode(0x104d6f0,p[o:o+10*n],n,12*n))
A,B,E,P=0x14000000,0x14100000,0x14200000,0x14300000
coords,coords2=nodes(0),nodes(2)
edge=decode(0x104d8a0,p[sec[5][0]:sec[5][0]+14*n5],n5,16*n5)
assert 0<=e<min(n5,0x1000)
flags,_,s,t=struct.unpack_from('<IHHH',edge,e*16)
print('flags / nodes',hex(flags),s,t,sec)
assert not flags & 0x8000, 'shape area required, not tested'
def setup(v):
 for dest,data in ((A,coords),(B,coords2),(E,edge)):v.put(dest,data)
 v.put(P+0x1c,struct.pack('<IIIIIIII',A,n0,B,n2,0,0,E,n5))
 v.put(STACK+0x10,struct.pack('<I',P));v.put(STACK+0x38,struct.pack('<I',OUT))
 v.put(STACK+0x14,struct.pack('<I',SENTINEL))
v=VM(rom);v.base=0xfd1000
out,_=v.run(b'',entry=0x106066a,allowed=(0x106066a,0x10607f0),setup=setup,
 abi={'r9':e,'r13':3,'r8':64},output_size=768)
n=v.regs()['r0']; assert n==2
# Independent wire cross-check: no secondary endpoint, S1 tags or delta points.
assert flags==0 and sec[1][1]==0
xy=[]; pos=sec[0][0]
while pos<sec[1][0]:
    d,x,y=struct.unpack_from('<Hii',p,pos);pos+=10
    xy.append((x,y))
    for _ in range(d):
        dx,dy=struct.unpack_from('<Hh',p,pos);pos+=4
        x+=dx;y+=dy;xy.append((x,y))
assert len(xy)==n0 and pos==sec[1][0]
assert (s,t)==struct.unpack_from('<HH',p,sec[5][0]+14*e+6)
for i,j in enumerate((s,t)):
    assert struct.unpack_from('<ii',out,12*i)==xy[j]
print(json.dumps(dict(block=b,edge=e,n=n,steps=v.steps,points=[struct.unpack_from('<iiI',out,i*12) for i in range(n)],file_sha=hashlib.sha256(mp).hexdigest(),parcel_sha=hashlib.sha256(p).hexdigest())))
