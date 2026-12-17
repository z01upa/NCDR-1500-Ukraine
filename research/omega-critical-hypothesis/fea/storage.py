"""Audit storage selection from original FEA directory metadata and two-byte zlib headers."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import json,sys

def run(path):
 data=Path(path).read_bytes()
 out=[]
 for level in range(4):
  nx,ny=unpack_from('>II',data,124+76*level)
  off,=unpack_from('>I',data,172+76*level)
  c=Counter()
  min_compressed=None;max_raw=0
  for i in range(nx*ny):
   a,n,count,b=unpack_from('>IIHI',data,off+i*10)
   if not count:continue
   size=b-a
   if size==n:
    c['raw']+=1;max_raw=max(max_raw,n)
    if size>=2:
     cmf,flg=data[a:a+2]
     c['raw_starts_like_zlib']+=int((cmf&15)==8 and (cmf>>4)<=7 and (cmf*256+flg)%31==0)
   else:
    cmf,flg=data[a:a+2]
    if (cmf&15)!=8 or (cmf>>4)>7 or (cmf*256+flg)%31 or (flg&32):
     raise ValueError('unexpected compressed framing')
    c['packed']+=1;c['packed_larger_than_raw']+=int(size>n)
    c[f'zlib_window_{1<<((cmf>>4)+8)}']+=1;c[f'zlib_flevel_{flg>>6}']+=1
    min_compressed=n if min_compressed is None else min(n,min_compressed)
  out.append(dict(level=level,minimum_expanded_packed=min_compressed,maximum_raw=max_raw,**c))
 return dict(sha256=sha256(data).hexdigest(),levels=out)
if __name__=='__main__':print(json.dumps([run(p) for p in sys.argv[1:]],indent=2,sort_keys=True))
