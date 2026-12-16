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
 import multipage as mp
 batches=[]; keys=set(); decode=load_zip_reader(reader)
 for key,v in sorted(by.items()):
  n=sum(map(len,v.values()))
  if len(v)!=1:stats['collision_quarantined']+=n;continue
  for batch in batches:
   if len(batch)<mp.N and not any(key.startswith(k) for k in batch):
    batch.append(key);break
  else:batches.append([key])
  keys.add(key);stats['detached_selected']+=n
 assert sum(stats.values())==109444
 assert out.name.endswith('.DETACHED_ADDRESS_ONLY')
 out.mkdir()
 index={};parts=[]
 def pack(batch):
  s=spec(batch)
  try:data=mp.build(s)
  except ValueError as err:
   if len(batch)<2 or 'capacity' not in str(err):raise
   h=len(batch)//2;pack(batch[:h]);pack(batch[h:]);return
  part=out/str(len(parts)); part.mkdir()
  for key,val in data.items():(part/FILES[key]).write_bytes(val)
  read={k:(part/f).read_bytes() for k,f in FILES.items()}
  mp.verify(read,s,decode)
  assert mp.build(s)==read
  for row in s['cities'][0]['roads']:
   k=row['label'];assert k not in index
   index[k]=[part.name,row['id'],by[k]]
  parts.append({k:sha(part/f) for k,f in FILES.items()})
  altered=dict(read); altered['RL']=read['RL'][:-1]
  try:mp.verify(altered,s,decode)
  except (ValueError,AssertionError):pass
  else:raise RuntimeError('truncated RL accepted')
 for batch in batches:pack(batch)
 assert keys==set(index)
 assert len({(w,i) for _,_,v in index.values() for group in v.values() for w,i,_ in group})==stats['detached_selected']
 raw=out/'index.json'
 raw.write_text(json.dumps(dict(index=index,parts=parts),sort_keys=True,ensure_ascii=False))
 print(json.dumps(dict(scope='DETACHED_HOST_SHARDS_ONLY_NOT_NATIVE_S8',source='© OpenStreetMap contributors, ODbL',pins=pins,keys=len(keys),counts=dict(stats),prefix_not_selected=0,capacity_not_selected=0,parts=len(parts),truncated_RL_rejected=len(parts),distinct_source_labels=len({n for _,_,v in index.values() for n in v}),index_sha256=sha(raw),release='NO_GO',activation=False),indent=2))
if __name__=='__main__':run(sys.argv[1:])
