import json,hashlib,collections as C,sys
from pathlib import Path
from xml.etree import ElementTree as E
import osmium
from atlas_region import label
from review_identity import witness
report,source,pbf=map(Path,sys.argv[1:])
report=json.loads(report.read_bytes())['report']['source']
assert hashlib.sha256(source.read_bytes()).hexdigest()==report['source_sha256']
with pbf.open('rb') as h:
 assert hashlib.file_digest(h,'sha256').hexdigest()=='82c23adb881ae522359af9fc11a2b95077ab089dd1d156ee38bb9bf0833e8dad'
geom=C.defaultdict(list)
for w,i,u,v in report['retained_way_segment_node_ids']: geom[w].append((i,u,v))
groups=C.defaultdict(lambda:C.defaultdict(set)); nm={}
for w in E.parse(source).findall('way'):
 i=int(w.get('id'))
 if i not in geom:continue
 rs=[int(x.get('ref')) for x in w.findall('nd')]
 assert all(sorted(rs[k:k+2])==sorted((u,v)) for k,u,v in geom[i])
 n=w.find("tag[@k='name']")
 nm[i]=None if n is None else n.get('v')
 if nm[i]:
  try:k=label(nm[i])
  except ValueError:continue
  groups[k][nm[i]].add(i)
assert set(nm)==set(geom)
groups={k:v for k,v in groups.items() if len(v)>1}
touched=set().union(*(s for g in groups.values() for s in g.values()))
rels=[]
class Scan(osmium.SimpleHandler):
 def relation(self,r):
  kind=r.tags.get('type')
  if kind not in ('street','associatedStreet'):return
  roads={m.ref for m in r.members if m.type=='w' and m.role=='street'}
  if not roads&touched:return
  houses={(m.type,m.ref) for m in r.members if m.role=='house' and m.type in ('n','w','r')}
  rels.append(dict(kind=kind,id=r.id,version=r.version,name=r.tags.get('name'),name_uk=r.tags.get('name:uk'),street=roads,houses=houses))
Scan().apply_file(str(pbf),locations=False)

from origin_probe import examine
print(json.dumps(examine(groups,rels,nm,witness,label),sort_keys=True))
