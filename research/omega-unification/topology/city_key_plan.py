"""Exact source-ID to logical/physical key projection only. Never emits a city map."""
import collections as C,csv,hashlib,json,sys
from decimal import Decimal
from pathlib import Path
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.PARCEL_PROVENANCE_VALIDATOR import table,row_at,inflate
def sha(b):return hashlib.sha256(b).hexdigest()
missing,pl,geo,receipt,mp=map(Path,sys.argv[1:])
plan,geom,r=[json.loads(p.read_bytes()) for p in (pl,geo,receipt)]
assert sha(pl.read_bytes())=='842585d7cde328e1803c177a6602dfe78cd197e7415147ad9f77e028c614bd3f'
assert sha(missing.read_bytes())=='35ebf603bf9b1e25fa0c0e5491676f0606a37280f10d6d66479d048cf5479c19'
assert sha(geo.read_bytes())==r['geometry_receipt_sha256']
assert sha(mp.read_bytes())==plan['candidate_sha256']==r['candidate_sha256']
want=set(map(tuple,plan['conditional_source_keys']))
kept={tuple(k):(a,b) for *k,a,b in geom['report']['source']['retained_way_segment_node_ids']}
kept.update({(w,i):(a,b) for w,i,a,b,*_ in r['restored_source_incidence']})
od=C.Counter(n for e in kept.values() for n in e)
xy={};add={}
for row in csv.DictReader(missing.read_text(encoding='utf-8-sig').splitlines()):
 k=int(row['way_id']),int(row['segment_index_0'])
 if k not in want:continue
 a,b=[int(row['node_'+t]) for t in 'ab'];add[k]=(a,b)
 for n,t in zip((a,b),'ab'):
  pt=tuple(round(Decimal(row[f+'_'+t])*100000) for f in ('lon','lat'))
  assert xy.setdefault(n,pt)==pt
assert set(add)==want and not set(add)&set(kept)
_,cat,rect=table(mp)
gs=[]
for p in range(len(rect)):
 m,z=row_at(mp,cat,p);gs.append(read(inflate(z,m['raw_size'])))
byxy=C.defaultdict(list)
for p,g in enumerate(gs):
 for h in g['nodes']:byxy[g['coordinates'][h]].append((p,h))
counts=C.Counter(xy.values())
anchor={}
for n,pt in xy.items():
 if n in od:
  [ph]=byxy[pt]; anchor[n]=ph
 else:assert not byxy[pt],(n,pt)
grp=C.defaultdict(set)
for a,b in add.values():grp[a].add(b);grp[b].add(a)
bynew=C.defaultdict(set)
for n,pt in xy.items():bynew[pt].add(n)
for v in bynew.values():
 for u in v:grp[u].update(v)
todo=set(grp); groups=[]
while todo:
 work=[min(todo)]; group=set()
 while work:
  n=work.pop()
  if n not in todo:continue
  todo.remove(n);group.add(n);work.extend(grp[n])
 groups.append(group)
owner={};added=C.defaultdict(list); group_count=C.Counter()
for group in groups:
 [p]={anchor[n][0] for n in group if n in anchor}
 x,y,X,Y=rect[p]
 assert all(x<=xy[n][0]<=X and y<=xy[n][1]<=Y for n in group)
 for n in group:
  owner[n]=p
  if n not in anchor:added[p].append(n)
 group_count[p]+=1
# Template canonical rows, preserve original ordering through same x/y.
projected={};old_remap={};ext_changes=C.Counter();native_slot_checks=0
for p,news in added.items():
 g=gs[p]
 items=[(g['coordinates'][h][0],0,h) for h in g['nodes']]+[(xy[n][0],1,n) for n in news]
 items.sort()
 nextindex=0
 for _,kind,k in items:
  if kind:projected[k]=(p,nextindex); width=1
  else:
   old_remap[p,k]=(p,nextindex)
   width=1+(len(g['nodes'][k]['refs'])>=5)
  nextindex+=width
 assert nextindex<=4096
for n,(p,h) in anchor.items():projected[n]=old_remap.get((p,h),(p,h))
assert len(set(projected.values()))==len(projected)
for (_, _),(a,b) in add.items():
 assert projected[a]!=projected[b] and projected[a][0]==projected[b][0]
# Quantify legacy endpoint witnesses invalidated by head-address changes.
for p,g in enumerate(gs):
 for e in g['edges']:
  for external,h in e['ends']:
   if external and len(byxy[g['secondary'][h]])==1:
    dest,dh=byxy[g['secondary'][h]][0]
    if old_remap.get((dest,dh),(dest,dh))!=(dest,dh):ext_changes[dest]+=1
   if not external:
    assert h in g['nodes'];native_slot_checks+=1
pairs=[tuple(sorted((projected[a],projected[b]))) for a,b in add.values()]
dup_pairs=sum(n-1 for n in C.Counter(pairs).values())
# Negative: a dictionary keyed solely on owner+XY drops at least one source ID per collision.
coorprojection={(owner[n],xy[n]):projected[n] for n in xy}
assert len(coorprojection)<len(projected)
print(json.dumps(dict(scope='isolated SOURCE-ID projection, no MP0 emission or routing acceptance',city_sha256=sha(mp.read_bytes()),prospective_edges=len(add),ownership_groups=len(groups),owners=len(group_count),existing_anchor_ids=len(anchor),new_nodes=len(xy)-len(anchor),distinct_projected_keys=len(set(projected.values())),key_merge_negative_dropped_ids=len(projected)-len(coorprojection),parallel_projected_pairs=dup_pairs,old_heads_that_shift=sum(a!=b for a,b in old_remap.items()),old_external_endpoint_witnesses_that_target_shifted_heads=sum(ext_changes.values()),old_local_slot_checks=native_slot_checks)))

if False:
    # Reserved for full candidate writer, deliberately not enabled in this plan.
    pass
