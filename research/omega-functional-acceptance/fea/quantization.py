"""Falsify fixed coordinate lattice hypotheses from local stock originals."""
from collections import defaultdict
from hashlib import sha256
from math import gcd
from pathlib import Path
from struct import unpack_from
import json,sys
from fea_records import cell,records

def run(p):
 d=Path(p).read_bytes(); out=[]
 for l in range(4):
  nx,ny=unpack_from('>II',d,124+76*l)
  o,=unpack_from('>I',d,172+76*l)
  stats=defaultdict(lambda:[0,0,0,0,0,0,0])
  for i in range(nx*ny):
   if not unpack_from('>H',d,o+10*i+8)[0]: continue
   b,n,*_=cell(d,l,i)
   for _,_,f in records(b,n):
    s=stats[f.kind]; s[0]+=1
    x0,y0=f.points[0]
    # GCD at arbitrary lattice offset uses coordinate differences, not origin.
    if s[0]==1:s[5:]=[x0,y0]
    s[1]=gcd(s[1],x0-s[5]);s[2]=gcd(s[2],y0-s[6])
    for x,y in f.points[1:]:
     s[3]=gcd(s[3],x-x0);s[4]=gcd(s[4],y-y0)
  out.append({str(k):dict(records=s[0],first_point_lattice=s[1:3],interior_delta_lattice=s[3:5],
                         all_vertices_lattice=[gcd(s[1],s[3]),gcd(s[2],s[4])]) for k,s in stats.items()})
 return dict(sha256=sha256(d).hexdigest(),by_level=out)
if __name__=='__main__':print(json.dumps([run(p) for p in sys.argv[1:]],indent=2,sort_keys=True))
