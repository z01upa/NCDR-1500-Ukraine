"""Preregistered EUZ tangent-failure families; integer predicates, local curvature strata and positivity controls."""
from pathlib import Path
import sys,collections,json,math,statistics,hashlib
from adaptive_s4_031 import load_image,heads,cw,vec
from quantized_angle_control_031 import metrics
from collections import Counter,defaultdict
def arm(path):
 center=path[0];pts=[p for i,p in enumerate(path[1:],1) if p!=center and path[i-1]!=p]
 a=vec(center,pts[0]);b=vec(center,pts[min(1,len(pts)-1)]);c=vec(center,path[-1]);return a,b,c
def angular(a,b):
 return abs(math.degrees(math.atan2(a[0]*b[1]-a[1]*b[0], a[0]*b[0]+a[1]*b[1])))
def label(x):return {True:'match',False:'failure',None:'tie_or_zero'}[x]
def cohort(base,work):
 h,im=load_image(base,work,'EUZ');bad=sorted({tuple(map(int,l.split())) for l in (work/'EUZ.cw-cases').read_text().splitlines()});assert len(bad)==72
 pool={k:v for p in sorted({q for q,j in bad}) for k,v in heads(h,im,p)};positives=defaultdict(list)
 for k,v in sorted(pool.items()):
  if v['tangent'] is True:positives[v['match_key']].append(k)
 taken_c={pool[k]['center'] for k in bad};pos={}
 for key in bad:
  p,j=key;v=pool[key];c=[k for k in positives[v['match_key']] if k not in pos and pool[k]['center'] not in taken_c]
  if c:
   k=min(c,key=lambda k:(p!=k[0],abs(k[0]-p),abs(k[1]-j),k));pos[k]=key;taken_c.add(pool[k]['center'])
 assert len(pos)==71
 records=[]
 for k in sorted(set(bad)|set(pos)):
  v=pool[k];arms=[arm(path) for path in v['sequence']];first,second,chord=map(list,zip(*arms));angles=[(math.atan2(y,x)/(2*math.pi))%1 for x,y in first];fixed=angles==sorted(angles,reverse=True)
  assert cw(first)==v['tangent'] and cw(second)==v['second_distinct'] and cw(chord)==v['chord']
  curves=list(map(angular,first,second));ds=sorted(angles);sep=min(((y-x)%1)*360 for x,y in zip(ds,ds[1:]+ds[:1]));short=min(max(abs(x),abs(y)) for x,y in first)
  d,sh,ex,sid=v['match_key'];z='rescued30' if k in bad and v['second_distinct'] else 'residual42' if k in bad else 'newly_wrong3' if not v['second_distinct'] else 'positive_still_correct68'
  m={'first':label(cw(first)),'second':label(cw(second)),'chord':label(cw(chord)),'strict_fixed_start':label(fixed),'ignoring_orientation':label(v['unoriented_s5'])}
  for x in (5,15,30,45):
   m[f'second_if_max_deviation_ge_{x}_deg']=label(cw(second if max(curves)>=x else first));m[f'second_only_on_arms_deviation_ge_{x}_deg']=label(cw([b if a>=x else f for a,b,f in zip(curves,second,first)]))
  for x in (1,2,4,8):
   m[f'second_only_on_first_steps_le_{x}_E5']=label(cw([b if max(abs(f[0]),abs(f[1]))<=x else f for f,b in zip(first,second)]))
  for bins in (16,64,256):
   fixedq,anyq=metrics(angles,bins);m[f'quant_{bins}_fixed_ties_permitted']=label(fixedq);m[f'quant_{bins}_any_phase_ties_permitted']=label(anyq)
  records.append(dict(locator=dict(parcel=k[0],S4_slot=k[1]),matched_negative_locator=pos.get(k),stratum=z,degree=d,S10_arms=sh,opposite_foreign=ex,polarity_one=sid,max_outward_first_to_second_deg=round(max(curves),4),min_first_ray_gap_deg=round(sep,4),shortest_first_step_Linf_E5=short,initial_repeated=v['first_point_repeated'],results=m))
 im.mp.close()
 summary={}
 for group in ('rescued30','residual42','newly_wrong3','positive_still_correct68'):
  subset=[x for x in records if x['stratum']==group];n=len(subset);counts={k:dict(Counter(x['results'][k] for x in subset)) for k in subset[0]['results']}
  def extent(key):
   a=[r[key] for r in subset];return dict(min=min(a),median=statistics.median(a),max=max(a))
  summary[group]=dict(count=n,models=counts,degree=dict(Counter(x['degree'] for x in subset)),any_foreign=sum(r['opposite_foreign']>0 for r in subset),any_S10=sum(r['S10_arms']>0 for r in subset),max_deviation_deg=extent('max_outward_first_to_second_deg'),min_gap_deg=extent('min_first_ray_gap_deg'),short_step_E5=extent('shortest_first_step_Linf_E5'))
 assert [summary[g]['count'] for g in ('rescued30','residual42','newly_wrong3','positive_still_correct68')]==[30,42,3,68]
 return dict(scope='Fixed original 72 and exact deterministic matched 71 positives; geographic independent full-corpus transitions in separate table. Fitted selection on these cohorts alone would be leakage. E5 angular and Linf distance thresholds here are descriptive tests, not evidence of an OEM threshold.',schema='Outward first and second distinct points are rays from source head. No translation of nodes, no addition of vertices. Strict fixed-start definition downstairs uses absolute mathematical CCW angle descending without choosing a cyclic rotation.',summary=summary,cases=records,authorization='HELD; no source-based S4 branch ordering, no road permissions, no native status.')
if __name__=='__main__':
 b,w,o=map(Path,sys.argv[1:]);o.write_text(json.dumps(cohort(b,w),sort_keys=True,indent=2)+'\n')
