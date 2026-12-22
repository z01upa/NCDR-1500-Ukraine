"""Prespecified original-member matched analysis (long edges only). No stored-length regression, no permutation p-values on repeated roads."""
from collections import Counter,defaultdict
from pathlib import Path
import json
from statistics import median
def run(private,out):
    primary=[s for s in ('CD_7184','CD_7186') if (private/(s+'.pin')).is_file()];seen=defaultdict(list);allc=[]
    for ed in primary:
        for line in (private/(ed+'.private')).open():
            p,e,n,ext,ni,old,new,el,*coords=line.split()
            n,ext,ni,old,new=map(int,(n,ext,ni,old,new))
            if n<65536:continue
            geom=tuple(tuple(map(int,x.split(','))) for x in coords);k=min(geom,geom[::-1])
            v=(ed,n,bool(ext),ni,old-n,new-n);seen[k].append(v);allc.append(v)
    # Mutable endpoint attribution across physical editions is tested against the exact same shape.
    crossed=[rs for rs in seen.values() if len({x[2] for x in rs})>1]
    match={}
    for ed in primary:
        # One indivisible canonical geometry per edition. Ambiguous stored length/role excluded.
        unique=defaultdict(set)
        for geom,rows in seen.items():
            for label,n,ext,ni,old,new in rows:
                if label==ed:unique[geom].add((n,ext,ni,abs(old),abs(new)))
        xx=[(next(iter(v)),k) for k,v in unique.items() if len(v)==1]
        free={k:r for r,k in xx if not r[1]};candidates=[]
        for (n,ext,ni,old,new),k in xx:
            if not ext:continue
            for j,(m,flag,mni,old_m,new_m) in free.items():
                if ni!=mni or 100*abs(n-m)>min(n,m):continue
                candidates.append((abs(n-m)/min(n,m),k,j,n,m,old,old_m,new,new_m))
        used=set();aa=[]
        for score,k,j,n,m,old,old_m,new,new_m in sorted(candidates):
            if k in used or j in used:continue
            used.update([k,j]);aa.append((old-old_m,new-new_m))
        match[ed]={'pairs_disjoint':len(aa),'ambiguous_canonical_shapes_held':sum(len(v)>1 for v in unique.values()),
            'candidates_before_disjoint_selection':len(candidates),
            'Q13_external_excess_positive':sum(a>0 for a,b in aa),'Q13_external_excess_zero':sum(a==0 for a,b in aa),
            'Q13_external_excess_negative':sum(a<0 for a,b in aa),'Q13_median_signed_paired_difference_in_abs_error':median([a for a,b in aa]) if aa else None,
            'confirmed_direct_chordwise_external_excess_positive':sum(b>0 for a,b in aa),'confirmed_direct_chordwise_external_excess_zero':sum(b==0 for a,b in aa),'confirmed_direct_chordwise_external_excess_negative':sum(b<0 for a,b in aa)}
    result={'primary_originals':primary,'directly_read_long_physical_rows':len(allc),'matched_by_edition':match,'same_canonical_shape_seen_both_local_and_external':len(crossed),
        'role_changing_shapes_with_multiple_stored_lengths':sum(len({r[1] for r in rs})>1 for rs in crossed),
        'unmatched_inference':'No claims of causality or population extrapolation. Records remain physical observations. Matching criteria: one canonical shape per edition, exact number of interior vertices, length ratio <=1.01 (stored length conditions on outcome); greedy deterministic minimum relative difference disjoint matching.'}
    (out/'S10-MATCHED-LONG-GEOMETRY-031.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':
    import sys
    run(*(Path(x) for x in sys.argv[1:]))
