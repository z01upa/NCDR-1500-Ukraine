"""Run with pyosmium and envelope.pbf geometry.json confluence.json KEY_PREVIEW.json. © OpenStreetMap contributors, ODbL."""
import sys,json,osmium,hashlib
from pathlib import Path
from collections import defaultdict,Counter
if not __debug__: raise RuntimeError('assertions required')
p,g,c,k=map(Path,sys.argv[1:])
pins=['5783bceb097ac1f7a6f1befba494988851d414cde6da836cda5aef93db392766','be2bd1307df9413e154c5d3021f168ed50903332334d17eeeb1ee12b4133c3fc','782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707','85ca45659a2ad4aae04a1adfed9875f029c165a8bc1740ae7ded571285d16731']
assert [hashlib.sha256(x.read_bytes()).hexdigest() for x in (p,g,c,k)]==pins
g,c,k=(json.loads(x.read_bytes()) for x in (g,c,k))
assert k['map_sha256']==c['candidate_sha256'] and k['activated'] is False
coll=k['protected_preview']['collisions']
lookup={n:key for key,v in coll.items() for n in v}
edges=defaultdict(list)
for w,i,a,b,*_ in g['report']['source']['retained_way_segment_node_ids']+c['restored_source_incidence']:
 edges[w].append((i,a,b))
ways={}
relations=defaultdict(set)
for o in osmium.FileProcessor(str(p),osmium.osm.WAY|osmium.osm.RELATION):
 if o.type_str()=='w':
  if o.id in edges and o.tags.get('name') in lookup:
   n=[x.ref for x in o.nodes]
   for i,a,b in edges[o.id]:assert sorted(n[i:i+2])==sorted([a,b])
   ways[o.id]=(o.version,dict(o.tags))
 elif o.tags.get('type') in ('associatedStreet','street'):
  for m in o.members:
   if m.type=='w' and m.role=='street' and m.ref in ways:
    relations[m.ref].add((o.id,o.version,o.tags.get('street:id',''),o.tags.get('old_name','')))
out={}
for key,counts in sorted(coll.items()):
 rows=Counter()
 sets=Counter()
 missing=[]
 for w,(v,t) in ways.items():
  if lookup[t['name']]!=key:continue
  size=len(edges[w]);rows[t['name']]+=size
  sets[tuple(sorted(relations[w]))]+=size
  if key.endswith('ZUBENKA') and t.get('old_name')!='Тимурівців вулиця':
   missing.append([w,v,size,t.get('old_name:ru',''),sorted(relations[w])])
 assert rows==counts
 out[key]={'membership':[dict(witness=r,segments=s) for r,s in sorted(sets.items())]}
 if missing:
  assert sum(x[2] for x in missing)==40
  out[key]['without_direct_uk_history']=missing
print(json.dumps(dict(release='NO_GO',activated=False,map_sha256=k['map_sha256'],groups=out,source='© OpenStreetMap contributors ODbL; explicit street roles only, not address acceptance'),ensure_ascii=False,indent=2))
