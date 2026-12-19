"""Read-only pinned editions and independently transcribed NavigationRem metric."""
from hashlib import file_digest,sha256
from pathlib import Path
import os
import runpy
import struct
import sys

BNL='0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd'
SC='58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c'
MEDIA={
    'BNL':(BNL,'CD_7184','BNLZ.MP0','5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'),
    'SC':(SC,'CD_7186','SCZ.MP0','d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a'),
}
NAV_DATA='f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3'
TABLE_SHA='35dbe89bfa3784a41b0493bc1ad1f53746e30eefdd15001f1e5ee89a29effa56'
S0_SHA='773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c'
SHAPE_SHA='3a0bf3f626544096d1a2f0d68ce9bf362e8084828eca9f345e15e622e3286f8a'
COS_STEP_DEG=.65536
PRE_LIMIT=0x11862
SQ_LIMIT=0x7fa6
NORTH=0x747b
EAST=29918


def need(val,msg):
    if not val:
        raise ValueError(msg)


def sha(b):
    return sha256(b).hexdigest()


def load_bound_file(p,h):
    b=Path(p).read_bytes()
    need(sha(b)==h,f'wrong source: {Path(p).name}')
    return b


def table_from_module(modules):
    a=load_bound_file(Path(modules)/'NavigationRem.dll'/'section_2.bin',NAV_DATA)
    start=0x10d92e8-0x10d7000
    raw=a[start:start+278]
    need(sha(raw)==TABLE_SHA,'wrong Q13 table bytes')
    return struct.unpack('<139h',raw)


def sources(root, reader, shape):
    w=root/'genesis_001'
    sys.path.insert(0,str(w))
    from physical_witness import StockISO, decode_parcel, ROW, dual, record
    load_bound_file(reader,S0_SHA)
    load_bound_file(shape,SHAPE_SHA)
    s0=runpy.run_path(str(reader))['s0']
    sub=runpy.run_path(str(shape))['sub']
    return StockISO, decode_parcel, ROW, dual, record, s0, sub


def disc_member(iso,key,helpers):
    StockISO,_,_,dual,record,_,_=helpers
    expected,label,member,want=MEDIA[key]
    class Iso(StockISO):
        def __init__(self, f):
            self.fd=f.fileno()
            self.length=os.fstat(self.fd).st_size
            need(file_digest(f,'sha256').hexdigest()==expected,'wrong original media')
            raw=self.read(16*2048,2048)
            need(raw[:7]==b'\x01CD001\x01' and dual(raw,128,2)==2048 and
                raw[40:72].rstrip(b' ')==label.encode(),'wrong original descriptor')
            self.root=record(raw[156:156+raw[156]])
    with iso.open('rb') as f:
        d=Iso(f)
        info=d.entries(d.entries(d.root)['DB'])[member]
        x=d.file(info)
    need(sha(x)==want,'wrong MP0 member')
    return x


def layout(mp0, helpers):
    ROW=helpers[2]
    need(mp0[:13]==b'(*$SIEMENS&^)' and len(mp0)>=114,'not MP0')
    n,=struct.unpack_from('<I',mp0,86)
    old,=struct.unpack_from('<H',mp0,112)
    need(n==old and 114+28*n<len(mp0),'MP0 catalogue bounds')
    rows=[]
    for p in range(n):
        *_,a,raw,z=ROW.unpack_from(mp0,114+p*ROW.size)
        need(114+n*ROW.size<=a<a+z<=len(mp0),'physical MP0 extent')
        rows.append((a,raw,z))
    return rows


def parcel(mp0,row,p,helpers):
    a,raw,z=row
    page=helpers[1](mp0[a:a+z],raw)[1]
    return list(helpers[6](page,p,helpers[5]))


def c_trunc_div(a,b):
    return (1 if a>=0 else -1)*(abs(a)//b)


def cos_coeff(y1,y2, t):
    lat=abs(c_trunc_div(y1+y2,2))
    while lat>>16>=138:
        lat//=10
    i=lat>>16
    f=(lat&0xffff)>>10
    return ((64-f)*t[i]+f*t[i+1]+32)>>6


def sqrt_seed_newton_once(m):
    if not m:
        return 0
    v=m; k=1
    while v>2*k:
        k*=2;v//=2
    q=(v+k)//2
    return (q+m//q)//2


def native(a,b,t):
    """Interpret transcribed integer operations, in normal map coordinate domain."""
    x=abs(b[0]-a[0]); y=abs(b[1]-a[1])
    k=0
    while y>PRE_LIMIT:
        y>>=1;k+=1
    y*=NORTH
    x>>=k
    if x:
        while x>PRE_LIMIT:
            x>>=1;y>>=1;k+=1
        x*=cos_coeff(a[1],b[1],t)
    while x>SQ_LIMIT or y>SQ_LIMIT:
        x>>=1;y>>=1;k+=1
    z=sqrt_seed_newton_once(x*x+y*y) if x and y else (x or y)
    return z>>(13-k) if k<=13 else z<<(k-13)
