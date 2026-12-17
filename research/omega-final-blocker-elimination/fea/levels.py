"""Compare same typed polyline shapes across original adjacent FEA levels."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
import json,sys
from fea_records import cell,records
def level(d,l):
 nx,ny=unpack_from('>II',d,124+76*l); off,=unpack_from('>I',d,172+76*l)
 shapes=Counter(); kinds=Counter()
 for i in range(nx*ny):
  if not unpack_from('>H',d,off+i*10+8)[0]: continue
  b,c,*_=cell(d,l,i)
  for _,_,f in records(b,c):
   pts=min(f.points,f.points[::-1]); k=f.kind
   key=sha256(pack(f'>H{len(pts)*2}i',f.subtype,*(v for pt in pts for v in pt))).digest()
   shapes[k,key]+=1; kinds[k]+=1
 return shapes,kinds
def run(p):
 d=p.read_bytes(); a,ak=level(d,0); out=[]
 for l in range(1,4):
  b,bk=level(d,l); overlap=Counter()
  for (k,_),n in (a&b).items(): overlap[k]+=n
  out.append(dict(levels=[l-1,l],fine=ak,coarse=bk,exact_overlap=overlap,
       fine_total=sum(ak.values()),coarse_total=sum(bk.values()),same=sum(overlap.values())))
  a,ak=b,bk
 return dict(input_sha256=sha256(d).hexdigest(),adjacent=out)
if __name__=='__main__':print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2))
