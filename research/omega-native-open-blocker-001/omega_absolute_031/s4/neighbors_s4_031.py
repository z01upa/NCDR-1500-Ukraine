"""Discriminate missing local arms from missing map geometry using *full outward shapes* of richer originals."""
from collections import Counter,defaultdict
from pathlib import Path
import sys,tempfile,subprocess,json
from exception_s4_031 import target_cases,inspect,local_edges,load_image
def run(base,work,exe):
 ts=target_cases(base,work);centers={t['center'] for t in ts.values()};datasets={}
 with tempfile.TemporaryDirectory(dir=work) as tmp:
  coords=Path(tmp)/'known-centers';coords.write_text(''.join(f'{x} {y}\n' for x,y in sorted(centers)))
  for f in sorted(work.glob('CD_*.MP0')):
   h,im=load_image(base,work,f.stem);ps=map(int,subprocess.check_output([str(exe.resolve()),str(f.resolve()),str(coords.resolve())]).split());all_arms=defaultdict(list);local=defaultdict(list)
   for p in ps:
    xy,ext,edges,inc,hd,ok=inspect(h,im,p)
    for j,items in inc.items():
     if xy[j] not in centers or j not in hd:continue
     paths=local_edges(j,edges,inc);hdr=hd[j];re=ok and Counter((e,side) for e,side,_ in paths)==Counter(hdr['refs'])
     local[xy[j]].append((p,j,hdr['d'],re,paths,hdr))
    for e,(flag,L,shape,(u,v)) in edges.items():
     for side,line in [(0,shape),(1,shape[::-1])]:
      if line[0] in centers:all_arms[line[0]].append((p,e,side,bool(flag&(4096<<side)),line))
   datasets[f.stem]=(all_arms,local);im.mp.close()
 results=[]
 for i,(k,t) in enumerate(sorted(ts.items()),1):
  reg,p,j=k;c=t['center'];ret=t['retained'];orig_arms,orig_heads=datasets[reg];scope=orig_arms[c];peers=[]
  for name,(arms,locals_) in datasets.items():
   cand=[x for x in locals_[c] if any(l==ret for e,s,l in x[4])]
   if len(cand)!=1:continue
   pp,jj,d,ok,rows,hdr=cand[0]
   if not(ok and len(rows)>1):continue
   assert d==t['d']
   lens=Counter(l for e,s,l in rows);lens[ret]-=1;other=list(lens.elements())
   assert len(other)==d-1
   eq=[]
   for path in other:
    eq.append(dict(exact_external_other_parcels=sum(pp_!=p and ext and line==path for pp_,e,side,ext,line in scope),exact_local_other_parcels=sum(pp_!=p and not ext and line==path for pp_,e,side,ext,line in scope),exact_origin_parcel=sum(pp_==p and line==path for pp_,e,side,ext,line in scope),same_opposite_XY_not_exact_shape=sum(pp_!=p and line[-1]==path[-1] and line!=path for pp_,e,side,ext,line in scope)))
   # Preserve/invalidate S4 order after projection: slots matching valid on the same physical head.
   # Raw-number equality of the donor's entire tuple was measured separately; not correspondence.
   src_ix=[idx for idx,es in enumerate(t['raw']) if es==(t['edge'],t['side'])]
   donor_ret=[(e,s) for e,s,l in rows if l==ret];dst_ix=[idx for idx,es in enumerate(hdr['refs']) if es in donor_ret]
   peers.append(dict(edition=name,arm_support=eq,retained_same_head_arm_position=src_ix==dst_ix,retained_position_unambiguous=len(src_ix)==len(dst_ix)==1,geometry=tuple(sorted(other))))
  assert peers
  unique=len({r['geometry'] for r in peers});source=peers[0]['arm_support'];matches=[sum(q['exact_external_other_parcels']>0 for q in z['arm_support']) for z in peers];first=matches[0]
  results.append(dict(id=f'C{i:02}',origin=dict(edition=reg,parcel=p,S4_head=j),recorded_degree=t['d'],other_full_paths=t['d']-1,richer_peer_editions=len(peers),distinct_richer_neighborhoods=unique,among_peers_external_neighbor_recovered_range=[min(matches),max(matches)],richer_peers=[{kk:vv for kk,vv in z.items() if kk!='geometry'} for z in peers],origin_other_parcels_S2_edges_from_same_XY=sum(pp_!=p and ext for pp_,e,s,ext,line in scope)))
 summary=Counter()
 for z in results:
  n=z['other_full_paths'];pe=z['richer_peers'];r=pe[0]['arm_support'];lo,hi=z['among_peers_external_neighbor_recovered_range'];summary['cases']+=1;summary['missing_local_arm_occurrences']+=n;summary['all_peers_geometry_agree']+=z['distinct_richer_neighborhoods']==1;summary['all_extra_donor_shapes_found_external_neighbors']+=lo==hi==n;summary['at_least_one_found_external_neighbors']+=lo>0;summary['extra_shapes_found_in_origin_foreign_neighbors']+=sum(a['exact_external_other_parcels']>0 for a in r);summary['extra_shapes_found_in_origin_same_parcel']+=sum(a['exact_origin_parcel']>0 for a in r);summary['donor_retained_arm_position_matches_all_peers']+=all(u['retained_same_head_arm_position'] for u in pe);summary['donor_retained_arm_position_differs_all_peers']+=all(not u['retained_same_head_arm_position'] for u in pe)
 return dict(cases=results,summary=summary,scope='All eight ordinary S0/S2 runs searched, branch orientation normalized to outward. Exact comparison of *all* source vertices, not just co-located nodes. Additional branch in richer edition counts only for uniquely anchored mutually reciprocal physical head. Across multiple richer peers each target shape is counted once in summary; case detail retains per-edition counts.',authoring='No transfer of raw slots, no road permissions, no dated head emission, no native acceptance.')
if __name__=='__main__':
 a,b,c,d=map(Path,sys.argv[1:]);d.write_text(json.dumps(run(a,b,c),sort_keys=True,indent=2)+'\n')
