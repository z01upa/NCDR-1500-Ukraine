from native_address import parcel, table, split, pin
from tools.NCDR224_INDEPENDENT_VERIFIER import s0
from pathlib import Path
import struct,json,sys
cases=((19487,438,472437,472436),(19487,438,472445,472436),(19487,438,472446,472436),(19487,432,472454,472469),(19489,3,472362,477232),(19489,3,472362,477210),(19489,13,472465,472502),(19489,13,472465,472362),(19489,3,472502,477232),(19489,3,472502,477210),(19489,498,474031,472502),(19489,498,474032,472502),(19489,7,474091,472502),(19489,7,474091,472362),(19489,13,474123,472502),(19489,13,474123,472362),(19489,27,474126,477211),(19489,27,474126,477169),(19489,2,474138,474123),(19489,495,477169,472502),(19489,495,477169,472362),(19489,490,477186,472502),(19489,490,477186,472362),(19489,498,477210,472502),(19489,489,477211,472502),(19489,489,477211,472362),(19489,498,477232,472502))
db=Path(sys.argv[1])
pins={'CEZ.MP0':'a5ec5f9b24f1dc647bc199bd08d8d0ada75623a26ce367aeb406d718a4fe9736',
      'CE.RD':'57b261e4e3ba80b96f3ddd43feb0d2188a1587c4fd55cd33c2b0c8c4f7d02d58'}
mp,rd=(pin(db/f,h) for f,h in pins.items())
def name(k):
  a=94+60*k
  return rd[a:a+4].hex(),rd[a+24:a+60].split(b'\0')[0]
def addr(b):
  out={}
  for sec,w in ((7,7),(8,11),(9,13)):
    t,n=table(b,sec)
    for off in range(n):
      e,_,rd=split(t[off*w:(off+1)*w])
      out.setdefault(e,set()).add(rd)
  return out
def graph(b):
  idx=[struct.unpack_from('<HH',b,4*j) for j in range(11)]
  def section(i):
    (o,n),(e,_)=idx[i:i+2]
    return b[o:e],n
  p,n=section(0); s,n2=section(2); edge,k=section(5)
  xy,_=s0(p,n); remote,_=s0(s,n2,True)
  assert len(edge)==k*14
  edges=[]
  for j in range(k):
    f,=struct.unpack_from('<H',edge,j*14)
    a,b=struct.unpack_from('<HH',edge,j*14+6)
    u=(bool(f&0x1000),a);v=(bool(f&0x2000),b)
    edges.append(dict(ends=(u,v)))
  return dict(coordinates=xy,secondary=remote,edges=edges)
cache={}
def load(p):
  if p not in cache:
    b=parcel(mp,p)
    cache[p]=(graph(b),addr(b))
  return cache[p]
n=struct.unpack_from('<I',mp,86)[0]
boxes=[struct.unpack_from('<4i',mp,114+24*p) for p in range(n)]
targets={tuple(load(p)[0]['coordinates'][h]) for p,h,_,_ in cases}
secondary_candidates = {xy:set() for xy in targets}
for c in range(n):
  b=parcel(mp,c)
  start,count=struct.unpack_from('<HH',b,8)
  end=struct.unpack_from('<H',b,12)[0]
  if count:
    remote,_=s0(b[start:end],count,True)
    for xy in targets.intersection(remote):
      secondary_candidates[xy].add(c)
results=[]
for p,h,o,t in cases:
  g,a=load(p)
  q=tuple(g['coordinates'][h])
  nears=[]
  for c,(x,y,X,Y) in enumerate(boxes):
    if c not in secondary_candidates[q] and not (x<=q[0]<=X and y<=q[1]<=Y):continue
    b=parcel(mp,c)
    cs,s2=tuple(struct.unpack_from('<HH',b,4*j)[1] for j in (0,2))
    if not cs and not s2:continue
    try:g2,a2=load(c)
    except ValueError as e: 
      raise ValueError(f'cannot interpret witness candidate at parcel {c}') from e
    for j,e in enumerate(g2['edges']):
      ends=[(external,idx) for external,idx in e['ends'] if (g2['secondary'] if external else g2['coordinates'])[idx]==q]
      if ends:
        nears.append((c,j,ends, sorted(a2.get(j,[]))))
  local=[(j,ee,names) for c,j,ee,names in nears if c==p]
  target=[(c,j,ee) for c,j,ee,names in nears if t in names]
  als=[(c,j,k) for c,j,ee,names in nears for k in names if name(k)==name(t) and k!=t]
  roads=sorted(set(k for c,j,ee,names in nears for k in names))
  foreign=[(c,j) for c,j,ends,_ in nears if c!=p and any(x for x,_ in ends)]
  remote_local=[]
  for c,j in foreign:
    gg,aa=load(c)
    local_idxs={i for remote,i in gg['edges'][j]['ends'] if not remote}
    for ri,other in enumerate(gg['edges']):
      if ri!=j and any(not remote and i in local_idxs for remote,i in other['ends']):
        remote_local.extend((c,ri,r) for r in aa.get(ri,set()) if r==t or name(r)==name(t))
  results.append(dict(case=(p,h,o,t),target_at_equal_endpoints=target,byte_equal_city_and_stem_aliases=als,
       local_edges=len(local),all_edges=len(nears),foreign_candidates=foreign,
       target_or_alias_at_far_local_endpoint=sorted(set(remote_local))))
print(json.dumps({'cases':results, 'pins':pins, 'summary':{
 'exceptions':len(results),
 'with_additional_equal_s2_endpoint':sum(bool(q['foreign_candidates']) for q in results),
 'with_exact_rd_at_equal_endpoint':sum(bool(q['target_at_equal_endpoints']) for q in results),
 'with_alias_at_equal_endpoint':sum(bool(q['byte_equal_city_and_stem_aliases']) for q in results),
 'with_target_or_alias_at_remote_edge_other_local_endpoint':sum(bool(q['target_or_alias_at_far_local_endpoint']) for q in results)
 },'scope':'Static original CE stock bytes, does not infer graph identity from coordinates or execute IL consumer'},sort_keys=True,indent=2))
