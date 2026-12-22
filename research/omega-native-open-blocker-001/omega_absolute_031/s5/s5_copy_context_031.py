"""Original cross-parcel negative control, not cross-parcel topological or traffic proof.
Select reciprocal candidate endpoint domains in *one* volume, independently of unknown S5 fields. Require one candidate per direction, different parcels and an equal ordered complete shape.
"""
import argparse,collections,functools,json,sqlite3
from pathlib import Path
from s5_corpus_031 import compact,dump,check
from s5_matched_tiles_031 import image
def origin(B,D,W,edition):
    h,im=image(B,D/('EUZ.MP0' if edition=='EUZ-2956' else edition+'.MP0'))
    q="select g,min(ends),min(p),max(p) from obs where ctx in (1,2) group by g having min(ctx)!=max(ctx) and min(p)!=max(p) order by g"
    db=sqlite3.connect((W/(edition+'.private.sqlite')).resolve().as_uri()+'?mode=ro&immutable=1',uri=True); cs=collections.Counter();out=[]
    obs=collections.defaultdict(list)
    for g,p,e,ctx in db.execute('select g,p,e,ctx from obs where ctx in (1,2)'):obs[g].append((p,e,ctx))
    @functools.lru_cache(maxsize=48)
    def page(p):return list(h.parcel(im,p,checking=False))
    for g,ends,_,__ in db.execute(q):
        cs['candidate_directed_geometries']+=1;a=obs[g]
        if len(a)!=2 or a[0][0]==a[1][0]:cs['ambiguous_candidate_excluded']+=1;continue
        (p,i,x),(r,j,y)=a;A=page(p)[i];C=page(r)[j];check(A[0]==i and C[0]==j and A[4]==C[4] and compact(A[4])==g,'physical shape');check((A[1]^C[1])&0x3000==0x3000,'opposite domains')
        cs['reciprocal_geometry_pairs']+=1
        result={'identical_S10_presence':bool(A[1]&0x8000)==bool(C[1]&0x8000),'same_stored_metric':A[3]==C[3],'identical_remaining_word':not (A[1]^C[1])&0x4fff,'identical_other_four':A[2]==C[2],'same_physical_ordinal':i==j,'same_both_indices':A[5:7]==C[5:7]}
        result['same_remaining_prefix']=result['identical_remaining_word'] and result['identical_other_four']
        result['same_metric_different_other_four']=result['same_stored_metric'] and not result['identical_other_four']
        result['same_metric_different_remaining_word']=result['same_stored_metric'] and not result['identical_remaining_word']
        out.append((bytes(ends),result))
    db.close();im.mp.close();return cs,out
def main(B,D,W,out):
    order=['EUZ-2956']+sorted(i.name.split('.')[0] for i in W.glob('CD_*.counts.json'))
    train=sqlite3.connect((W/'EUZ-2956.private.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    seen={s for s, in train.execute('select distinct ends from obs')};train.close()
    results={};a=collections.Counter();t=collections.Counter()
    for edition in order:
        c,items=origin(B,D,W,edition);unique=collections.Counter()
        for ends,flags in items:
            for k,v in flags.items():c[k]+=int(v)
            if edition!='EUZ-2956' and ends not in seen:
                unique['qualified_endpoints']+=1
                for k,v in flags.items():unique[k]+=int(v)
                seen.add(ends)
        a.update(c);t.update(unique);results[edition]={'physical_counts':dict(c),'training_and_prior_holdout_endpoint_disjoint':dict(unique)}
    dump(out,dict(design=__doc__,selection='Start from the prior 48 systematically placed triplets per volume, 4,235 same-volume opposite-domain groups. Exclude ambiguous multiplicities. Original S5, S0/S2 and S10 reread; no masks used for matching except the previously known domain/shape grammar. Holdout removes *every* EUZ sampled unordered endpoints pair and earlier accepted heldout endpoints. Same shape and domains establish neither real road identity nor passage between parcels.',physical_pooled=dict(a),independent_heldout_pairs=dict(t),volumes=results,interpretation='Every qualified pair in this measured group has the same unassigned prefix and stored metric despite different point indices. A physical relocation alone need not change unknown bits. This neither supplies a default value for new roads nor establishes inter-parcel passage, native acceptance or any physical traffic permission.',physical_generation_authorized=False,native_acceptance=False))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('members',type=Path);p.add_argument('private_sample',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.base,a.members,a.private_sample,a.out)
