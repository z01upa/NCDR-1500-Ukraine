"""Adaptive ordinary-field control: match exact ordered full geometry across different tile namespaces.
Look for original counterexamples to context sufficiency; reread the actual row and S4 neighborhood on each side. No original bytes or per-road references published.
"""
import argparse,collections,hashlib,itertools,json,sqlite3,sys,tempfile
from pathlib import Path
from s5_corpus_031 import compact,dump,check
from s5_matched_tiles_031 import image
def load_star(h,im,p,e,proof):
    data=list(h.parcel(im,p));j,f,opaque,length,path,u,v=data[e]; check(j==e and compact(path)==proof,'private row identity')
    raw=im.decode(p);t=list(h.PAIR.iter_unpack(raw[:44]));head=memoryview(raw)[t[4][0]:t[5][0]]
    def describe(side,n):
        if f&(1<<(12+side)):return None
        b=head[10*n:10*n+20];deg=b[0]&15;off=4 if deg>4 else 2;sm=b[1] if deg>4 else b[0]>>4
        # Reject unbound S4 arms; incidence must name the *same local side and same physical point*.
        ar=[(int.from_bytes(b[off+2*k:off+2*k+2],'little'),(sm>>k)&1) for k in range(deg)]
        source_inc=[(key,z) for key,of,_,_,_,left,right in data for z,end in enumerate((left,right)) if not of&(1<<(12+z)) and end==n]
        if sorted(ar)!=sorted(source_inc) or len(set(ar))!=len(ar):return None
        out=[]
        for ind,z in ar:
            full=data[ind][4];oriented=full if z==0 else full[::-1]
            out.append(compact(oriented))
        return tuple(sorted(out)),tuple(out),ar.index((e,side))
    return im.rows[p][:4],(u,v,e),f,opaque,length,(describe(0,u),describe(1,v))
def run(base,inputs,work,out):
    names={f.name.split('.')[0]:f for f in work.glob('*.counts.json')}
    ims={};hs=None
    for name in names:
        file=inputs/('EUZ.MP0' if name=='EUZ-2956' else name+'.MP0');hs,ims[name]=image(base,file);check(ims[name].label==name,'member pin')
    with tempfile.TemporaryDirectory(dir=work) as td:
        db=sqlite3.connect(Path(td)/'groups.sqlite');db.executescript('pragma journal_mode=off;create table obs(label,p,e,g,length,ctx,degreea,degreeb,mode,opaque);')
        for lab in sorted(names):
            db.execute('attach ? as src',(str(work/(lab+'.private.sqlite')),));db.execute('insert into obs select ?,p,e,g,length,ctx,degA,degB,mode,other from src.obs',(lab,));db.commit();db.execute('detach database src')
        db.execute('create index grp on obs(g,length,ctx,degreea,degreeb)')
        db.execute('create temp table tr(g blob primary key) without rowid');db.execute("insert or ignore into tr select g from obs where label='EUZ-2956'")
        q='''select g,length,ctx,degreea,degreeb from obs group by g,length,ctx,degreea,degreeb
        having count(distinct label)>1 and (min(mode)<>max(mode) or min(opaque)<>max(opaque)) order by g,length,ctx,degreea,degreeb'''
        groups=list(db.execute(q)); stats=collections.Counter();tested=collections.Counter()
        # Different editions of a common skeleton are not independent roads. Report per logical-observation group too.
        gsets=collections.defaultdict(set);tally=collections.Counter()
        # Decode repeated witness pages with a small cache by per-row; no full national staging.
        from functools import lru_cache
        @lru_cache(maxsize=2048)
        def witness(l,p,e,g):return load_star(hs,ims[l],p,e,g)
        for g,L,c,da,dbb in groups:
            obs=collections.defaultdict(list)
            for lab,p,e,m,o in db.execute('select label,p,e,mode,opaque from obs where g=? and length=? and ctx=? and degreea=? and degreeb=?',(g,L,c,da,dbb)):
                obs[lab].append((p,e,m,o))
            no_train=not db.execute('select 1 from tr where g=?',(g,)).fetchone()
            for x,y in itertools.combinations(sorted(obs),2):
                if len(obs[x])!=1 or len(obs[y])!=1:stats['ambiguous_per_edition_pair_excluded']+=1;continue
                a,b=obs[x][0],obs[y][0]
                if a[2:]==b[2:]:continue
                A=witness(x,a[0],a[1],g);B=witness(y,b[0],b[1],g)
                check((A[2]&0x4fff,A[3])==a[2:] and (B[2]&0x4fff,B[3])==b[2:] and A[4]==B[4]==L,'observed prefix differs from original')
                pair=x+'/'+y;tested[pair]+=1
                flags={'reread_changed_prefix_pairs':True,'absent_training_geometry':no_train,'cross_tile_bounds':A[0]!=B[0],'all_three_slots_same':A[1]==B[1],'different_word_unmapped':(A[2]&0x4fff)!=(B[2]&0x4fff),'different_following_four_bytes':A[3]!=B[3]}
                star=not any(s is None for s in A[5]+B[5])
                flags['both_complete_local_incidence_stars_verified']=star
                if star:
                    same=all(u[0]==v[0] for u,v in zip(A[5],B[5])); flags['same_both_unordered_stars']=same
                    ordered=all(u[1:]==v[1:] for u,v in zip(A[5],B[5]));flags['same_both_ordered_stars_and_edge_rank']=ordered
                    flags['same_all_slots_and_ordered_stars']=ordered and A[1]==B[1]
                    flags['unseen_training_same_stars']=same and no_train
                for k,v in flags.items():
                    if v:stats[k]+=1;gsets[k].add(g)
        db.close()
    for im in ims.values():im.mp.close()
    dump(out,{'adaptive_trigger':'The first fixed 32 changed-page comparisons in CentralEurope found 3 prefix conflicts conditional on shape, length, endpoint domains and degree; adding all three slot indices eliminated the 3. Four other regional editions have no identical EUZ catalogue bounds. This follow-up tests the same hypothesis without requiring identical boundaries and explicitly controls one-hop topology.','selection':'All differential groups in the frozen sampled observations of each member, with identical ordered full path, length, endpoint domains and local degrees, distinct unassigned first 6 bytes, distinct source editions, unique eligible occurrence per edition. Then reopen original stock row and S4 references. Purposeful counterexample retrieval; no accuracy/prevalence estimate. Foreign or surplus/missing nonreciprocal incident lists are not used to certify stars. Steer clear of road-permission semantics.','members_reread_by_digest':len(names),'candidate_observation_groups':len(groups),'physical_pair_counts':dict(stats),'distinct_directed_geometry_group_counts':{k:len(v) for k,v in gsets.items()},'pairs_by_edition':dict(tested),'conditional_findings':'Specifically, a positive same_all_slots_and_ordered_stars counterexample refutes sufficiency of all those inputs. If zero, this design does NOT refute it; nor does absence establish a rule. No new fill values authorized.','native_acceptance':False})
if __name__=='__main__':
    q=argparse.ArgumentParser();q.add_argument('base',type=Path);q.add_argument('mp0_dir',type=Path);q.add_argument('work',type=Path);q.add_argument('out',type=Path);a=q.parse_args();run(a.base,a.mp0_dir,a.work,a.out)
