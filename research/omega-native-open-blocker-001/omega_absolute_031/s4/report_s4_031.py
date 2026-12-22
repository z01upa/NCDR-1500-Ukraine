"""Publish aggregate S4 records only; source geometry and copy identifiers remain private."""
import argparse,collections,hashlib,json,itertools
from pathlib import Path
def fp(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def dump(folder,name,value):(folder/(name+'-031.json')).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def compare_families(files):
 # Exact full coordinate strings in outward order, not approximate angle or hash matches.
 # Require 1:1 family per edition; ignore geometrically indistinguishable arms.
 all_f={}
 for f in files:
  d={};rep=amb=0
  for line in f.open():
   p,h,byte,c,*arms=line.rstrip().split()
   arm=[x.split(':') for x in arms];refs=[tuple(map(int,x[0].split(','))) for x in arm];paths=tuple(x[1] for x in arm)
   key=(c,tuple(sorted(paths)))
   if len(set(paths))!=len(paths):
    amb+=1;continue
   if key in d:
    rep+=1;d[key]=None
   else:d[key]=(paths,refs,int(byte),p,h)
  all_f[f.stem]=(d,rep,amb)
 results=[]
 for a,b in itertools.combinations(all_f,2):
  u,v=all_f[a][0],all_f[b][0];c=collections.Counter();ds=collections.defaultdict(collections.Counter)
  for k in u.keys()&v.keys():
   if u[k] is None or v[k] is None:c['duplicate_group_excluded']+=1;continue
   x,r,byt,parcel1,head1=u[k];y,s,byt2,parcel2,head2=v[k];d=len(x)
   ord1={p:i for i,p in enumerate(x)};perm=tuple(ord1[p] for p in y)
   changed=any(r[ord1[p]][0]!=t[0] for p,t in zip(y,s))
   sidechanged=any(r[ord1[p]][1]!=t[1] for p,t in zip(y,s))
   q=ds[d];q['matched']+=1;q['slots_changed']+=changed;q['side_changed']+=sidechanged;q['same_exact_order']+=x==y;q['same_cyclic_order']+=any(x[i:]+x[:i]==y for i in range(d));q['same_byte1']+=byt==byt2;q['same_order_but_changed_slot']+=changed and x==y;q['changed_order']+=x!=y
   q['changed_byte1_with_same_slots_and_sides']+=byt!=byt2 and not changed and not sidechanged
   q['changed_byte1_same_physical_head_slot']+=byt!=byt2 and head1==head2
   q['changed_byte1_same_parcel_head_order_side_and_slots']+=byt!=byt2 and (parcel1,head1)==(parcel2,head2) and x==y and not changed and not sidechanged
  results.append(dict(pair=[a,b],by_degree=ds,exceptions=c))
 return dict(sampling='Deterministic Mix64(centerXY) modulo 256; exact, absolute outward full S5/S10 polylines compared, no normalization except outward direction and arm permutation; all identical shape-arm and repeated-head families excluded. Identity of graph objects, common lineage and independent re-observations are not implied.',per_edition={k:{'unique_family_keys':len(d),'additional_same_family_rows_excluded':r,'ambiguous_arm_shape_heads':a} for k,(d,r,a) in all_f.items()},comparisons=results)
def report(base,work,out):
 man=base/'research/omega-native-open-blocker-001/map_factory_001'
 studies={p.name.split('.')[0]:json.loads(p.read_bytes()) for p in sorted(work.glob('*.study.json')) if p.stat().st_size}
 editions={};context={};order={};holds={};negative={};hist=collections.Counter();pin_e='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e'
 required={p.stem[-4:] for p in man.glob('original_cd_*.json')}
 for k,data in studies.items():
  info={} if k=='EUZ' else json.loads((man/f'original_cd_{k[-4:]}.json').read_bytes())
  p=work/(k+'.MP0');mp=fp(p);assert mp==info.get('mp0_sha256',pin_e)
  z=data['cohorts'];editions[k]=dict(sha256=mp,iso_sha256=info.get('original_iso_sha256'),source=info.get('mp0_member','EUZ.MP0 (separate split-archive member, not another ISO)'),parcel_count=data['parcels'],withheld_parcels=data['held_parcels'],withheld_slots=data['held_s4_slots'],withheld_edges=data['held_s5'],first_unqualified_low_nibble={str(i):v for i,v in enumerate(data['first_unqualified_degree_hist']) if v},withheld_parcels_and_first_reason=data.get('withheld_parcels_and_reason',[]),s5_in_qualified_parcels=data['physical_s5'],heads_by_degree={d:r['heads'] for d,r in z[0].items()},local_endpoint_incidences=sum(r['arms'] for r in z[0].values()),unambiguous_complete_bidirectional_incidence_rechecked=True)
  context[k]={d:{'byte1_role':'active side vector, not unknown' if int(d)>4 else 'unclassified','physical_heads':v['heads'],'histogram':{i:n for i,n in enumerate(v['byte1_hist']) if n},'nonzero_after_active_slots':v['any_nonzero_tail'],'includes_unused_tail_bytes':int(d)!=4,'heads_with_S10_arm':v['any_shaped'],'heads_with_nonlocal_peer':v['any_opposite_foreign']} for d,v in z[0].items()}
  order[k]={d:{'all':r['tests'],'shaped_or_external':z[2][d]['tests'],'repeated_physical_slots':r['repeated_slot'],'zero_outgoing_tangent':r['zero_ray'],'equal_tangent_given_no_zero':r['equal_ray']} for d,r in z[0].items()}
  holds[k]={d:{'independent_heads':r['heads'],'overlap_excluded':z[0][d]['heads']-r['heads'],'tests':r['tests']} for d,r in z[1].items()} if k!='EUZ' else dict(scope='discovery only')
  negative[k]={}
  for d,r in z[0].items():
   neg={a:q[0]-q[1] for a,q in r['tests'].items() if q[0]>q[1]}
   negative[k][d]=neg
   if int(d)>=3:
    for a,(n,m) in r['tests'].items():
     hist[a+'_eligible']+=n;hist[a+'_counterexamples']+=n-m
 s=dict(scope='All counts physical, not deduplicated streets; first unsupported arity or failed typed-incidence check withholds its entire parcel to avoid guessing continuation span. Map data, cross-edition matched fingerprints and private tile tables are not published.',editions=editions,regional_iso_inputs_verified=len(editions)-1,expected_regional_isos=len(required),not_scanned=['CD_'+k for k in sorted(required) if 'CD_'+k not in editions],service_disc_excluded=True,withheld_reason_codes={'0..15':'outside qualified arity/continuation','16':'arm slot absent','17':'head side marked foreign','18':'marked side does not point back to head','19':'same (slot,side) used twice','20':'local S5 end unclaimed or extra claimed end'})
 dump(out,'S4-CORPUS',s);dump(out,'S4-ORDER-EXPERIMENTS',dict(pair_schema=['eligible','matches'],by_edition=order,clockwise='clockwise modulo cyclic rotation, first distinct local outgoing tangent; does not define slot zero',robust_scope='Conservative: every pair has |cross(u,v)| > |ux|+|uy|+|vx|+|vy|+2, guaranteeing signs under per-vector component error <=1 coordinate unit. Not proof of original authoring precision.',summary_degree_3_to_7=dict(hist)))
 dump(out,'S4-CONTEXT-FIELDS',context);dump(out,'S4-COUNTEREXAMPLES',dict(physical_counts=negative,index_order_or_bearing_does_not_prove_movements=True))
 dump(out,'S4-HOLDOUT',dict(discovery='EUZ',control='Original regional editions, only central 0.1 degree cells not occupied by any qualified EUZ head; conservatively rejects geometrically identical centers rather than assigning copies randomly. These controls may overlap each other; their sum is not an independent logical sample size. Exact shape-family pair comparisons below are descriptive, not holdout evidence.',controls=holds,matched_geometry=compare_families([work/(e+'.family') for e in studies])))
 dump(out,'S4-RESIDUAL-BLOCKERS',dict(status='BLOCKER 001 / NO_GO',native_acceptance=False,admitted_new_complete_heads=0,unknown=['anchor/start branch and exceptional windings','producer contract for compact byte +1','unoccupied tail semantics; no default fill','dated S0 alignment/continuation ownership for wider heads','missing/ambiguous outside-profile roads and held incidences','ordered slots and active side masks for unsupplied branch order'],generation='The known 21-bit one-arm codec is validated when the actual one-arm head is independently observed. Source/local degree alone cannot certify that head class. Authored candidates are diagnostic only: zero native fields emitted.',hypothesis_tests_on_originals=True))
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for k in ('base','work','out'):p.add_argument(k,type=Path)
 a=p.parse_args();report(a.base,a.work,a.out)
