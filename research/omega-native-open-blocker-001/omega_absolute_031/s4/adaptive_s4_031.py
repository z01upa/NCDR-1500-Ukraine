"""Targeted cohort: 72 preregistered EUZ clockwise exceptions, matched positives, exact edition repeats and +1."""
from pathlib import Path
import argparse,bisect,collections,functools,hashlib,itertools,json,math,mmap,struct,sys
from collections import Counter,defaultdict
def mapped(p):
 with p.open('rb') as f:return mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
def cw(rays):
 if any(r==(0,0) for r in rays):return None
 norm=[(x//math.gcd(x,y),y//math.gcd(x,y)) for x,y in rays]
 if len(set(norm))!=len(norm):return None
 # No floating-point comparison; signed integer cross products.
 def cmp(a,b):
  x,y=a;u,v=b;i=int(y<0 or y==0 and x<0)-int(v<0 or v==0 and u<0)
  return i or ((x*v-y*u<0)-(x*v-y*u>0))
 return sum(cmp(a,b)<0 for a,b in zip(norm,norm[1:]+norm[:1]))==1
def vec(a,b):return b[0]-a[0],b[1]-a[1]
def load_image(base,work,key):
 d=base/'research/omega-native-open-blocker-001/map_factory_001';sys.path.insert(0,str(d.resolve()));import heldout_uk as h
 class Img:decode=h.Image.decode
 p=work/(key+'.MP0');s=mapped(p);hsh=hashlib.sha256(s).hexdigest()
 pin='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e' if key=='EUZ' else json.loads((d/f'original_cd_{key[-4:]}.json').read_bytes())['mp0_sha256'];assert pin==hsh
 x=Img();x.mp=s;n=struct.unpack_from('<H',s,112)[0];x.rows=list(h.CAT.iter_unpack(s[114:114+24*n]));return h,x
def heads(h,im,p,centers=None):
 raw=im.decode(p);tb=list(h.PAIR.iter_unpack(raw[:44]));start,num=tb[4]; xy=h.coord(memoryview(raw)[tb[0][0]:tb[1][0]],tb[0][1],False)
 if centers is not None and set(xy).isdisjoint(centers):return
 edges={e:(f,line,u,v) for e,f,o,l,line,u,v in h.parcel(im,p,False)}
 j=0;staged=[]
 while j<num:
  at=start+10*j;d=raw[at]&15;wide=d>4
  if not 1<=d<=8 or j+1+wide>num:return
  if (centers is None or xy[j] in centers) and d>=3:
   slots=struct.unpack_from('<'+'H'*d,raw,at+(4 if wide else 2));bits=raw[at+1] if wide else raw[at]>>4
   seq=[];flags=[];sides=[];typed=True
   for i,slot in enumerate(slots):
    side=bits>>i&1
    if slot not in edges:typed=False;break
    f,line,u,v=edges[slot]
    if f&(4096<<side) or (u,v)[side]!=j:typed=False;break
    seq.append(line[::-1] if side else line);sides.append(side);flags.append(f)
   if typed:
    center=xy[j];assert all(v[0]==center for v in seq)
    pts=[[z for i,z in enumerate(path[1:],1) if z!=path[i-1] and z!=center] for path in seq]
    tangent=[vec(center,z[0]) if z else (0,0) for z in pts];second=[vec(center,z[min(1,len(z)-1)]) if z else (0,0) for z in pts];chord=[vec(center,v[-1]) for v in seq]
    stored=[(-x,-y) if side else (x,y) for (x,y),side in zip(tangent,sides)]
    key=(d,sum(bool(f&32768) for f in flags),sum(bool(f&(4096<<(1-side))) for f,side in zip(flags,sides)),sum(sides))
    yield (p,j),dict(center=center,match_key=key,family=tuple(sorted(seq)),sequence=tuple(seq),slots=tuple(slots),sides=tuple(sides),tangent=cw(tangent),second_distinct=cw(second),chord=cw(chord),unoriented_s5=cw(stored),first_point_repeated=any(v[0]==v[1] for v in seq))
  j+=1+wide
def features(rows):
 c=Counter()
 for x in rows:
  d,shape,ext,s=x['match_key'];c['degree_'+str(d)]+=1;c['any_S10']+=bool(shape);c['any_external_opposite']+=bool(ext);c['mixed_S5_orientation']+=0<s<d;c['first_point_repeated']+=x['first_point_repeated']
  for k in ('tangent','second_distinct','chord','unoriented_s5'):c[f"{k}_"+{True:'match',False:'failure',None:'tied_or_zero'}[x[k]]]+=1
 return dict(c)
def study(base,work):
 h,im=load_image(base,work,'EUZ')
 requested=[tuple(map(int,r.split())) for r in (work/'EUZ.cw-cases').read_text().splitlines()];assert len(set(requested))==len(requested)==72
 pool={k:v for p in sorted({p for p,j in requested}) for k,v in heads(h,im,p)};neg={k:pool[k] for k in requested};assert all(v['tangent'] is False for v in neg.values())
 positives=defaultdict(list)
 for k,v in sorted(pool.items()):
  if v['tangent'] is True:positives[v['match_key']].append(k)
 centers={v['center'] for v in neg.values()}; pos={};stats=Counter()
 for key,v in sorted(neg.items()):
  p,j=key;candidates=[k for k in positives[v['match_key']] if k not in pos and pool[k]['center'] not in centers]
  if not candidates:stats['no_exactly_matched_positive']+=1;continue
  k=min(candidates,key=lambda z:(z[0]!=p,abs(z[0]-p),abs(z[1]-j),z))
  pos[k]=pool[k];centers.add(pos[k]['center']);stats['same_parcel']+=k[0]==p;stats['other_discovery_parcel']+=k[0]!=p
 targets=defaultdict(list)
 for cohort,arr in [('first72',neg),('matched_positive',pos)]:
  for k,v in arr.items():targets[v['center']].append((cohort,k,v))
 independent={}
 im.mp.close()
 xs=sorted({x for x,y in targets});ys=defaultdict(list)
 for x,y in targets:ys[x].append(y)
 for f in sorted(work.glob('CD_*.MP0')):
  key=f.stem;h,im=load_image(base,work,key);c=defaultdict(Counter);observed=defaultdict(list);spatial=0
  for i,(xmin,ymin,xmax,ymax,*_) in enumerate(im.rows):
   sel={(x,y) for x in xs[bisect.bisect_left(xs,xmin):bisect.bisect_right(xs,xmax)] for y in ys[x] if ymin<=y<=ymax}
   if sel:
    spatial+=1
    for k,v in heads(h,im,i,sel):observed[v['center'],v['family']].append(v)
  for center,items in targets.items():
   for co,k,v in items:
    a=c[co];can=observed[center,v['family']];a['targets']+=1
    if len(can)!=1:
     a['absent_or_changed']+=not can;a['ambiguous_multiple']+=len(can)>1;continue
    z=can[0];a['unique_full_geometry_match']+=1;a['result_same']+=z['tangent']==v['tangent'];a['result_changed']+=z['tangent']!=v['tangent'];a['same_order']+=z['sequence']==v['sequence']
    if len(set(v['sequence']))==len(v['sequence']):
     ix={path:j for j,path in enumerate(z['sequence'])};a['changed_slots']+=any(v['slots'][j]!=z['slots'][ix[path]] for j,path in enumerate(v['sequence']));a['changed_orientations']+=any(v['sides'][j]!=z['sides'][ix[path]] for j,path in enumerate(v['sequence']))
  independent[key]=dict(candidate_catalogue_boxes=spatial,cohorts=c)
  im.mp.close()
 return dict(negative=features(neg.values()),positive=features(pos.values()),matching=dict(stats),match_contract='One unique positive matched on degree, S10 arm count, number of foreign opposite ends and number of side-1 ends. Same source parcel preferred; otherwise nearest ordinal in the preregistered EUZ exception-parcel pool. Center not reused. Descriptive conditioning, not causal inference.',across_editions=independent,identity='Candidate parcels selected by original S0 catalogue bounding boxes. Require absolute center plus unordered set of full oriented polylines. A changed region or missing match does not prove missing road. A repeated failure in multiple regions is not multiple independent OSM objects.')
def byte_study(work):
 def get(k):
  out={}
  for row in (work/(k+'.family')).open():
   p,h,b,xy,*arms=row.split();q=[x.split(':') for x in arms];seq=tuple(z[1] for z in q);r=tuple(tuple(map(int,z[0].split(','))) for z in q)
   if len(set(seq))!=len(seq):continue
   key=(xy,tuple(sorted(seq)));out[key]=None if key in out else (int(p),int(h),int(b),seq,r)
  return out
 a,b=get('EUZ'),get('CD_7184');buckets=defaultdict(Counter); groups=defaultdict(lambda:defaultdict(set));raw=Counter()
 for k in a.keys()&b.keys():
  if a[k] is None or b[k] is None:continue
  p,h,n,seq,r=a[k];P,H,N,Seq,R=b[k];assert seq==Seq
  varying=n!=N;idx='differing' if varying else 'stable';z=buckets[idx];z['heads']+=1;z[f'degree_{len(r)}']+=1
  z['head_slot_changed']+=h!=H;z['parcel_ordinal_changed']+=p!=P;z['S5_slots_changed']+=r!=R
  z['head_slot_same']+=h==H;z['S5_slots_same']+=r==R
  z['high_5_bits_changed']+=(n>>3)!=(N>>3);z['low_3_bits_changed']+=(n&7)!=(N&7)
  rr=[e for e,s in r];RR=[e for e,s in R]
  if len(r)<=4:
   for fac in [1,2,4,8,-1,-2,-4,-8]:
    for label,delta in [('head_slot',H-h),('first_S5_slot',RR[0]-rr[0]),('min_S5_slot',min(RR)-min(rr))]:
     z[f'delta_{label}_x{fac}_matches_mod256']+=((N-n)-fac*delta)%256==0
   for cp,ch,cb,cr in [(p,h,n,rr),(P,H,N,RR)]:
    for nm,ctx in [('degree_only',(len(r),)),('degree_and_head_slot',(len(r),ch)),('degree_head_and_first_S5',(len(r),ch,cr[0]))]:
     groups[nm][ctx].add(cb)
  raw['compact_pairs']+=len(r)<=4;raw['wide_pairs_not_compact_plus1']+=len(r)>4
 assert buckets['differing']['heads']==52 and buckets['stable']['heads']==3546
 return dict(cohorts=buckets,scope=raw,context_counterexamples={k:dict(distinct_context_keys=len(v),keys_with_multiple_values=sum(len(z)>1 for z in v.values())) for k,v in groups.items()},interpretation='Stable includes wide heads where byte+1 contains the known side vector; those are excluded from compact delta/context tests. All 52 differ despite identical full geometry. A rule based on a single ordinal/delta is a falsifiable alternative, not an authoring contract.')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('work',type=Path);p.add_argument('out',type=Path);a=p.parse_args();d=dict(angular=study(a.base,a.work),compact_byte_1=byte_study(a.work),allow_physical_generation=False);a.out.write_text(json.dumps(d,sort_keys=True,indent=2)+'\n')
