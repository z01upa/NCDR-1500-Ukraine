"""One-point, same-cell differential on an expanded stock payload. Never writes OEM bytes."""
import json,sys
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from dataclasses import replace
from fea_records import cell,records,encode

def run(path):
 d=Path(path).read_bytes()
 for level in (1,2,3):
  x,y,_,_,dx,dy,nx,ny=unpack_from('>8i',d,100+76*level)
  off,=unpack_from('>I',d,172+76*level)
  for i in range(nx*ny):
   if not unpack_from('>H',d,off+i*10+8)[0]:continue
   buf,n,*_=cell(d,level,i)
   for a,b,f in records(buf,n):
    if f.kind!=195:continue
    px,py=f.points[-1]
    if px+1>=x+(i%nx+1)*dx or px<x+i%nx*dx or not y+i//nx*dy<=py<y+(i//nx+1)*dy:continue
    encoded=encode(replace(f,points=f.points[:-1]+((px+1,py),)))
    updated=buf[:a]+encoded+buf[b:]
    if len(buf)!=len(updated) or (px,py)!=unpack_from('>ii',buf,b-8) or (px+1,py)!=unpack_from('>ii',updated,b-8):
     raise ValueError('independent absolute point check failed')
    changed=[j for j,(u,v) in enumerate(zip(buf,updated)) if u!=v]
    if not changed or any(not b-8<=j<b-4 for j in changed):
     raise ValueError('non-target byte changed')
    if len(list(records(updated,n)))!=n:raise ValueError('cell count changed')
    return dict(stock_sha256=sha256(d).hexdigest(),level=level,unmodified_neighbors=n-1,
                bytes_changed=len(changed),kind=195,held_same_cell=True,native_cid=False)
 raise ValueError('no suitable original feature')
if __name__=='__main__':print(json.dumps([run(p) for p in sys.argv[1:]],indent=2))
