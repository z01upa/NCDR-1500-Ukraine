"""Audit original locally-one / recorded-higher exceptions; private evidence never exported as geometry."""
import argparse,bisect,collections,hashlib,json,mmap,struct,sys
from pathlib import Path
from collections import Counter,defaultdict
from adaptive_s4_031 import load_image
def need(x,msg):
 if not x:raise ValueError(msg)
def inspect(h,im,p):
 raw=im.decode(p);tab=list(h.PAIR.iter_unpack(raw[:44]));off,n=tab[4];S0=h.coord(memoryview(raw)[tab[0][0]:tab[1][0]],tab[0][1],False);S2=h.coord(memoryview(raw)[tab[2][0]:tab[3][0]],tab[2][1],True);edges={};inc=defaultdict(list)
 for e,f,_,L,line,u,v in h.parcel(im,p,False):
  edges[e]=(f,L,line,(u,v))
  if not f&4096:inc[u].append((e,0))
  if not f&8192:inc[v].append((e,1))
 heads={};j=0;prevwide=False
 while j<n:
  at=off+j*10;d=raw[at]&15;wide=d>4
  if not 1<=d<=8 or j+1+wide>n:break
  side=raw[at+1] if wide else raw[at]>>4
  heads[j]=dict(d=d,byte=raw[at+1],refs=tuple((e,(side>>i)&1) for i,e in enumerate(struct.unpack_from('<'+'H'*d,raw,at+(4 if wide else 2)))),prevwide=prevwide)
  prevwide=wide;j+=1+wide
 return S0,S2,edges,inc,heads,j==n
def local_edges(head,edges,inc):
 return tuple((e,s,edges[e][2] if s==0 else edges[e][2][::-1]) for e,s in inc[head])
def target_cases(base,work):
 cases={};pins={}
 for nm in ('CD_7183','CD_7186'):
  h,im=load_image(base,work,nm);source=json.loads((work/(nm+'.study.json')).read_bytes())
  for p,reason in source['withheld_parcels_and_reason']:
   loc,ext,edges,inc,heads,fully=inspect(h,im,p);need(fully,'ambiguous traversal in target discovery')
   for hd,lst in inc.items():
    z=heads.get(hd);need(z is not None,'target library references continuation')
    if len(lst)!=1 or not 2<=z['d']<=4:continue
    ctr=loc[hd];e,s,path=local_edges(hd,edges,inc)[0];id=(nm,p,hd);pred=z['refs'];extra=Counter(pred)-Counter(lst);ca=Counter()
    for (slot,side),count in extra.items():
     if slot not in edges:ca['missing_local_S5_slot']+=count;continue
     f,_,l,ends=edges[slot];foreign=bool(f&(4096<<side));node=ends[side];coord=(ext if foreign else loc)[node]
     tag=('foreign_' if foreign else 'other_local_')+('same_XY' if coord==ctr else 'different_XY') if (foreign or node!=hd) else 'duplicate_same_typed_end'
     ca[tag]+=count
    found=e,s
    cases[id]=dict(center=ctr,retained=path,edge=e,side=s,opposite_foreign=bool(edges[e][0]&(4096<<(1-s))),raw=z['refs'],d=z['d'],byte=z['byte'],filled=Counter(z['refs'])[found],extras=ca,prevwide=z['prevwide'],duplicate_local_XY=loc.count(ctr)-1,foreign_XY_occurrences=ext.count(ctr),near_head_before=(hd-1 in heads),near_head_after=(hd+1 in heads),discovery_parcel_complete=fully)
  im.mp.close()
 need(len(cases)==27,'target count changed');return cases
def persist_locators(base,work,path):
 cases=target_cases(base,work);path.write_text(json.dumps([dict(edition=k[0],parcel=k[1],S4_head=k[2]) for k in sorted(cases)],indent=2)+'\n')
if __name__=='__main__' and len(sys.argv)>1 and sys.argv[1]=='locators':
 _,_,b,w,p=sys.argv;persist_locators(Path(b),Path(w),Path(p));sys.exit(0)
def cross_sets(base,work,targets,h26_geom,h26_rows):
 from adaptive_s4_031 import heads
 h,im=load_image(base,work,'EUZ');locs=[tuple(map(int,r.split())) for r in (work/'EUZ.cw-cases').read_text().splitlines()]
 by=defaultdict(set)
 for p,j in locs:by[p].add(j)
 xyz72={v['center'] for p,ids in by.items() for k,v in heads(h,im,p) if k[1] in ids};assert len(xyz72)==72
 im.mp.close()
 def read(f):
  d={}
  for row in f.open():
   p,h,b,xy,*arms=row.split();seq=tuple(a.split(':')[1] for a in arms)
   if len(set(seq))!=len(seq):continue
   k=(xy,tuple(sorted(seq)));d[k]=None if k in d else int(b)
  return d
 a=read(work/'EUZ.family');b=read(work/'CD_7184.family');g52={k for k in a.keys()&b.keys() if a[k] is not None and b[k] is not None and a[k]!=b[k]};assert len(g52)==52
 xy52={tuple(map(int,k[0].split(','))) for k in g52}
 xy27={v['center'] for v in targets.values()}
 import sqlite3
 con=sqlite3.connect(h26_geom.resolve().as_uri()+'?mode=ro&immutable=1',uri=True);hh=set();n=0
 for row in h26_rows.open():
  r=json.loads(row);x,y=con.execute('select '+('bx,by' if r['side'] else 'ax,ay')+' from segments where key=?',(r['edge'],)).fetchone()
  assert not r['physical_emission_authorized'];hh.add((round(x/100),round(y/100)));n+=1
 assert n==114;con.close()
 sets={'E72':xyz72,'B52':xy52,'C27':xy27,'H114':hh}
 return dict(scope='Intersections use absolute E5 centers only: zero excludes exact same-center identity, a nonzero overlap would require typed, full-shape and edition checks. Different namespaces are not equated. H114 is explicitly the staged three-parcel H26 cohort, not a dated profile.',centers={k:len(v) for k,v in sets.items()},pairwise={a+'_'+b:len(sets[a]&sets[b]) for i,a in enumerate(sets) for b in list(sets)[i+1:]})
def detailed(base,work,exe,h26_geom,h26_rows):
 import subprocess,tempfile
 cases=target_cases(base,work);sets=cross_sets(base,work,cases,h26_geom,h26_rows)
 to_check={v['center'] for v in cases.values()}|{v['retained'][-1] for v in cases.values()};number={k:f'C{i:02}' for i,k in enumerate(sorted(cases),1)}
 bycenter=defaultdict(list)
 for k,v in cases.items():bycenter[v['center']].append((k,v))
 reports={k:{} for k in cases}
 with tempfile.TemporaryDirectory(dir=work) as td:
  targets=Path(td)/'target-locations';targets.write_text(''.join(f'{x} {y}\n' for x,y in sorted(to_check)))
  for member in sorted(work.glob('CD_*.MP0')):
   name=member.stem;h,im=load_image(base,work,name)
   ps=[int(p) for p in subprocess.check_output([str(exe.resolve()),str(member.resolve()),str(targets.resolve())]).split()]
   options=defaultdict(list);paths=defaultdict(list);instances=defaultdict(list)
   for p in ps:
    xy,ext,edges,inc,heads,full=inspect(h,im,p)
    for bit,vects in enumerate((xy,ext)):
     for j,point in enumerate(vects):
      if point in to_check:instances[point].append((p,bit,j))
    for j,items in inc.items():
     center=xy[j]
     if center not in bycenter or j not in heads:continue
     rows=local_edges(j,edges,inc);hdr=heads[j];direc=tuple(sorted(one[2] for one in rows));typed=full and Counter((e,s) for e,s,_ in rows)==Counter(hdr['refs'])
     for k,t in bycenter[center]:
      if t['retained'] not in direc:continue
      options[k].append((p,j,hdr['d'],typed,sum(path==t['retained'] for path in direc),len(rows),hdr,direc))
    for e,(f,L,line,(u,v)) in edges.items():
     for side,path in [(0,line),(1,line[::-1])]:
      if path[0] not in bycenter:continue
      for k,t in bycenter[path[0]]:
       if t['retained']==path:paths[k].append((p,e,side,int(bool(f&(4096<<side))),int(bool(f&(4096<<(1-side)))),L))
   for k,t in cases.items():
    candidates=options[k];local=instances[t['center']];pe=paths[k]
    # Parcel + slot is not inferred across editions. Separate route geometry matches from qualified local incidence.
    q=dict(S0_instances=sum(b==0 for p,b,j in local),S2_instances=sum(b==1 for p,b,j in local),exact_retained_paths=len(pe),unique_anchor_candidates=len(candidates),ambiguous=len(candidates)>1)
    if len(candidates)==1:
     pp,j,deg,typed,multi,n,hdr,geom=candidates[0]
     q.update(header_degree=deg,actual_local_ends=n,observed_all_arms_reciprocal=typed,same_recorded_slots_and_sides=(t['raw']==hdr['refs']),same_local_head_slot=j==k[2],same_parcel_ordinal=pp==k[1],exact_retained_copies_in_other_parcels=sum(p!=pp for p,e,s,x,y,l in pe),other_parcel_S0_at_center=sum(p!=pp and b==0 for p,b,j in local),other_parcel_S2_at_center=sum(p!=pp and b==1 for p,b,j in local))
    reports[k][name]=q
   im.mp.close()
 details=[]
 for k,t in sorted(cases.items()):
  profile=reports[k];origin=profile[k[0]]
  assert origin['unique_anchor_candidates']==1 and origin['actual_local_ends']==1 and origin['header_degree']==t['d']
  quals=[z for z in profile.values() if z.get('observed_all_arms_reciprocal') and z.get('actual_local_ends',0)>1]
  groups=dict(unique_richer_reciprocal_edition=len(quals),richer_same_raw_template=sum(z['header_degree']==t['d'] and z['same_recorded_slots_and_sides'] for z in quals),richer_same_degree=sum(z['header_degree']==t['d'] for z in quals))
  details.append(dict(id=number[k],origin=dict(edition=k[0],parcel=k[1],S4_head=k[2]),observed_degree=t['d'],S5_local_degree=1,retained_ref_occurrences=t['filled'],surplus=t['extras'],retained_other_end_foreign=t['opposite_foreign'],head_is_continuation=False,previous_head_is_wide=t['prevwide'],S0_duplicates_in_parcel=t['duplicate_local_XY'],S2_same_position_in_parcel=t['foreign_XY_occurrences'],by_edition=profile,cross_evidence=groups,allow_dated_emission=False))
 return dict(scope='All S0 AND S2 coordinate runs of every parcel in all eight pinned maps searched, not just catalogue bounding boxes. Within candidate parcels use full retained oriented S5/S10 path, not radius/nearest road; more than one match stays ambiguous. Geometry twins, S2 positions or cross-edition shape matches alone do not authorize native transitions.',cohort_sets=sets,physical_count=27,cases=details,road_permissions=0,native_acceptance=False)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('work',type=Path);p.add_argument('exe',type=Path);p.add_argument('h26_geom',type=Path);p.add_argument('h26_rows',type=Path);p.add_argument('out',type=Path)
 a=p.parse_args();a.out.write_text(json.dumps(detailed(a.base,a.work,a.exe,a.h26_geom,a.h26_rows),sort_keys=True,indent=2)+'\n')
