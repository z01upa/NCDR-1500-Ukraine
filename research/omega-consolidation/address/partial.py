"""Compile bounded detached city prefix resources, without mutating or registering MP0."""
import sys,json,hashlib,importlib
from xml.etree import ElementTree as ET
from pathlib import Path
from collections import Counter,defaultdict
from city_prefix import emit,verify,SCHEMA,FILES,ROAD_NAME
from atlas_region import label
from consistency import load_zip_reader

def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def run(args):
 if not __debug__:raise RuntimeError('assertions required')
 src,g,c,base,reader,out=map(Path,args)
 pins=['b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52','be2bd1307df9413e154c5d3021f168ed50903332334d17eeeb1ee12b4133c3fc','782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707','06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1']
 assert [sha(f) for f in (src,g,c,base)]==pins
 g,c=[json.loads(p.read_bytes()) for p in (g,c)]
 assert c['candidate_sha256']==pins[-1]
 rows=defaultdict(list)
 for w,i,a,b,*_ in g['report']['source']['retained_way_segment_node_ids']+c['restored_source_incidence']:
  rows[w].append((i,a,b))
 by=defaultdict(lambda:defaultdict(list));stats=Counter();seen=set()
 for _,e in ET.iterparse(src):
  if e.tag not in ('node','way','relation'):continue
  if e.tag=='way' and (w:=int(e.get('id'))) in rows:
   assert w not in seen
   seen.add(w); ids=[int(x.get('ref')) for x in e.findall('nd')]
   for i,a,b in rows[w]:assert sorted(ids[i:i+2])==sorted([a,b])
   t=e.find("tag[@k='name']")
   if t is None: stats['unnamed']+=len(rows[w])
   else:
    n=t.get('v')
    try:key=label(n)
    except ValueError:key=''
    if not ROAD_NAME.fullmatch(key) or len(key)>35:stats['unsupported_label']+=len(rows[w])
    else:by[key][n].extend((w,i,int(e.get('version'))) for i,_,_ in rows[w])
  e.clear()
 assert seen==set(rows)
 def spec(keys):return dict(schema=SCHEMA,cities=[dict(id=0,label='KHARKIV',roads=[dict(id=i,label=k) for i,k in enumerate(sorted(keys))])])
 keys=[]
 for key,v in sorted(by.items(),key=lambda q:(-sum(map(len,q[1].values())),q[0])):
  n=sum(map(len,v.values()))
  if len(v)!=1:stats['collision_quarantined']+=n;continue
  if any(key.startswith(k) or k.startswith(key) for k in keys):stats['prefix_quarantined']+=n;continue
  try:emit(spec(keys+[key]))
  except ValueError as e:
   if 'capacity exceeded' not in str(e) and 'outside bounded road count' not in str(e):raise
   stats['capacity_not_selected']+=n;continue
  keys.append(key);stats['detached_selected']+=n
 assert sum(stats.values())==109444
 s=spec(keys);data=emit(s);check=verify(data,s,load_zip_reader(reader))
 assert emit(s)==data and all(len(by[k])==1 for k in keys)
 assert out.name.endswith('.DETACHED_ADDRESS_ONLY')
 out.mkdir()
 for key,val in data.items():(out/FILES[key]).write_bytes(val)
 info=dict(scope='DETACHED_HOST_READBACK_ONLY_NOT_BOUND_TO_PHYSICAL_S8',release='NO_GO',source='© OpenStreetMap contributors, ODbL',exact_parent_mp0_sha256=pins[-1],activation=False,native_runtime=False,spec=s,resources={k:sha(out/f) for k,f in FILES.items()},counts=dict(stats),provenance={k:by[k] for k in sorted(keys)})
 (out/'PARTIAL.json').write_text(json.dumps(info,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
 print(json.dumps(dict(keys=len(keys),counts=dict(stats),resources=info['resources'],release='NO_GO')))
if __name__=='__main__':run(sys.argv[1:])
