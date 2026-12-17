"""Detached city anchor-grid lab: do not register or rename as a shipping FEA."""
import hashlib,json,struct,sys
from pathlib import Path
from types import SimpleNamespace
from xml.etree import ElementTree as ET
root=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(root/'evidence'/p) for p in ('omega-kharkiv/integration','omega-kharkiv/compiler','omega-phoenix/factory')]
from lab_city_acceptance import physical_binding
from fea_records import Feature,encode,records,cell
def sha(d):return hashlib.sha256(d).hexdigest()
def load(n,h):
 b=Path(n).read_bytes()
 if sha(b)!=h:raise ValueError('wrong input revision')
 return b
mp=load(sys.argv[2],'06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1')
osm=load(sys.argv[3],'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52')
geo=json.loads(load(sys.argv[4],'be2bd1307df9413e154c5d3021f168ed50903332334d17eeeb1ee12b4133c3fc'))
receipt=json.loads(load(sys.argv[5],'782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707'))
binding=physical_binding(SimpleNamespace(base=root,detail=True),osm,geo,receipt,mp)
assert binding['binding_sha256']=='b8df5216ca216c914b380bab3fd226435374c69318550a3e950459cfd0d398f8'
from decimal import Decimal
nodes={int(n.get('id')):tuple(round(Decimal(n.get(k))*100000) for k in ('lon','lat')) for n in ET.fromstring(osm).iter('node')}
rows=[]
for _,_,name,u,v,*rest in binding['private_occurrence_rows']:
 a,b=nodes[u],nodes[v]
 if a==b:raise ValueError('degenerate display edge')
 # Do not claim name-to-road address binding here.
 rows.append((encode(Feature(125,3,9,a,5,b'',(a,b))),a,b))
x,y=(min(p[i] for _,a,b in rows for p in (a,b)) for i in (0,1))
X,Y=(max(p[i] for _,a,b in rows for p in (a,b)) for i in (0,1))
def build():
 # Keep deliberate non-native prefix, 4 equal coverage layers with test pitches.
 result=bytearray(404); result[:13]=b'LAB-FEA-ONLY!'
 struct.pack_into('>I',result,88,4)
 profiles=[]
 for z,(dx,dy) in enumerate(((100,100),(200,200),(400,400),(800,800))):
  nx,ny=(X-x)//dx+1,(Y-y)//dy+1
  def ix(p):return (p[0]-x)//dx+nx*((p[1]-y)//dy)
  groups=[[] for _ in range(nx*ny)]
  for raw,a,b in rows: groups[ix(a)].append(raw)
  d=len(result); offset=d+10*(nx*ny+1)
  hdr=100+76*z
  struct.pack_into('>8i',result,hdr,x,y,X,Y,dx,dy,nx,ny)
  struct.pack_into('>I',result,hdr+72,d)
  directory=bytearray(); data=bytearray()
  for g in groups:
   raw=b''.join(g); directory+=struct.pack('>IIH',offset+len(data),len(raw),len(g)); data+=raw
  result.extend(directory+struct.pack('>I',offset+len(data))+bytes(6)); result.extend(data)
  extent=list(map(len,groups))
  profiles.append(dict(count=sum(extent),grid=[nx,ny],nonempty=sum(bool(g) for g in groups),max_records=max(extent),max_logical_bytes=max(extent)*30,endpoint_overhangs=sum(ix(a)!=ix(b) for _,a,b in rows)))
 return bytes(result), profiles
out,levels=build()
assert build()[0]==out
from collections import Counter
expected=Counter((a,b) for _,a,b in rows)
for z,l in enumerate(levels):
 nx,ny=l['grid']; observed=Counter()
 for i in range(nx*ny):
  raw,n,a,b=cell(out,z,i)
  for start,end,r in records(raw,n):
   assert (r.kind,r.flags,r.subtype,r.mask,r.label)==(125,3,9,5,b'') and r.anchor==r.points[0]
   hdr=100+76*z
   _,_,_,_,dx,dy=struct.unpack_from('>6i',out,hdr)
   assert ((r.anchor[0]-x)//dx,(r.anchor[1]-y)//dy)==(i%nx,i//nx)
   observed[r.points]+=1
 assert expected==observed
p=Path(sys.argv[6]); assert p.name.endswith('.fealab')
with p.open('xb') as f:f.write(out)
print(json.dumps(dict(scope='DETACHED_CITY_ANCHOR_GRID_NO_SCALE_CID_OR_NAMES',release='NO_GO',mp0=sha(mp),osm=sha(osm),fea_lab=sha(out),bytes=len(out),levels=levels),indent=2))
