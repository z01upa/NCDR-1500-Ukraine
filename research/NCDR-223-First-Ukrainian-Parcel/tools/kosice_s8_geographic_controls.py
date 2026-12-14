"""Read-only cross-check of existing S8 aliases against nearby public OSM ways.
Usage: PYTHONPATH=. python3 tools/kosice_s8_geographic_controls.py EUZ.MP0 HISTORICAL_CHECKOUT KOSICE.osm
"""
import sys,json,struct,collections,math,unicodedata,xml.etree.ElementTree as ET
from pathlib import Path
from ncdr_mac.mp0 import raw_block
from tools.audit_road_name_index import logical_file
from tools.first_street_gate import EUZ, digest
p=Path(sys.argv[1]);
if digest(p)!=EUZ: raise ValueError("requires pinned EUZ")
sys.path.insert(0,sys.argv[2]); from src.readers.ncdx_container import read_index,iter_decoded_blocks
sys.path.insert(0,sys.argv[2]+"/research/geometry_breakthrough");from decoder import decode_mp0_polylines
rl,h,(tid,n)=logical_file(p.with_suffix('.RL'),iter_decoded_blocks,read_index)
def canon(t):
 return ''.join(ch for ch in unicodedata.normalize('NFKD',t.casefold()) if ch.isascii() and ch.isalnum())
raw=raw_block(p,1770);s,c=zip(*struct.iter_unpack('<HH',raw[:44]));lines=decode_mp0_polylines(raw)
rows=dict()
for i in range(c[8]):
 b=raw[s[8]+i*11:s[8]+i*11+11]
 e=struct.unpack_from('<H',b)[0]; k=struct.unpack_from('<I',b,3)[0];rows.setdefault(e,[]).append((i,k))
wanted={k for rs in rows.values() for i,k in rs}
aliases=collections.defaultdict(set)
for i in range(n):
 a=94+61*i; k=struct.unpack_from('<I',rl,a)[0]
 if k in wanted:aliases[k].add(rl[a+7:a+61].split(b'\0',1)[0].decode('cp1250','replace'))
r=ET.parse(sys.argv[3]).getroot()
nodes={n.get('id'):(float(n.get('lon'))*73400,float(n.get('lat'))*111195) for n in r.findall('node')}
ways=[]
for w in r.findall('way'):
 t={x.get('k'):x.get('v') for x in w.findall('tag')}
 if 'highway' not in t or not t.get('name'):continue
 q=[nodes.get(y.get('ref')) for y in w.findall('nd')]
 if len(q)>1 and None not in q:ways.append((w.get('id'),t['name'],list(zip(q,q[1:]))))
def dseg(p,a,b):
 dx,dy=b[0]-a[0],b[1]-a[1];q=dx*dx+dy*dy
 f=max(0,min(1,((p[0]-a[0])*dx+(p[1]-a[1])*dy)/q)) if q else 0
 return math.dist(p,(a[0]+f*dx,a[1]+f*dy))
r=[]
for e,ids in sorted(rows.items()):
 p=[(x*.734,y*1.11195) for x,y in lines[e]['coordinates_integer']]
 cp=[]
 for a,b in zip(p,p[1:]):
  n=min(20,1+math.ceil(math.dist(a,b)/10))
  cp.extend((a[0]+f*(b[0]-a[0])/n,a[1]+f*(b[1]-a[1])/n) for f in range(n))
 cp.append(p[-1])
 if not any(21.239*73400<x<21.251*73400 and 48.709*111195<y<48.719*111195 for x,y in cp):continue
 cor=[]
 for wid,name,segs in ways:
  d=[min(dseg(x,*z) for z in segs) for x in cp]
  if max(d)<15:cor.append((round(max(d),2),wid,name))
 if not cor and e!=314:continue
 keys=sorted({k for _,k in ids})
 names=sorted({nm for i in keys for nm in aliases[i]})
 cor.sort()
 r.append(dict(edge=e,rows=ids,iof_aliases=names,geographic_matches=cor[:6],exact_normalized_nearest=bool(cor and canon(cor[0][2]) in {canon(nm) for nm in names})))
print(json.dumps(dict(block=1770,all_s8_rows=c[8],all_s8_dwords_with_optional_alias=sum(bool(aliases[k]) for a in rows.values() for _,k in a),result=r),ensure_ascii=False,indent=2))
