"""Test geometry class across stock zoom levels, aggregated to avoid OEM exports."""
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import json,sys
from fea_records import cell,records

def run(path):
 d=Path(path).read_bytes(); out=[]
 for l in range(4):
  x,y,_,_,dx,dy,nx,ny=unpack_from('>8i',d,100+76*l)
  o,=unpack_from('>I',d,172+76*l); tally=defaultdict(Counter)
  for i in range(nx*ny):
   if not unpack_from('>H',d,o+i*10+8)[0]:continue
   b,n,*_=cell(d,l,i)
   bounds=(x+i%nx*dx,y+i//nx*dy)
   for _,_,f in records(b,n):
    if f.kind not in (125,190,195,182,183):continue
    t=tally[f.kind]; pts=f.points
    t['records']+=1;t['closed_ring']+=len(pts)>=4 and pts[0]==pts[-1]
    t['zero_length']+=all(z==pts[0] for z in pts)
    t['labeled']+=bool(f.label);t['two_vertices']+=len(pts)==2
    t['anchor_equals_first']+=f.anchor==pts[0]
    t['start_end_on_cell_seam']+=all(any(z[j] in (bounds[j],bounds[j]+(dx,dy)[j]) for j in (0,1)) for z in (pts[0],pts[-1]))
    t['flags_%d'%f.flags]+=1;t['subtype_%d'%f.subtype]+=1
  out.append(tally)
 return dict(sha256=sha256(d).hexdigest(),levels=out)
if __name__=='__main__':print(json.dumps([run(p) for p in sys.argv[1:]],indent=2,sort_keys=True))
