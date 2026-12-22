"""OMEGA031: sample ordinary MP0 geometry records; publish counts, not bytes or coordinates.
Input MP0 files are private, identified by the MF001 member pins. Never read firmware/media auth.
"""
import argparse, collections, hashlib, json, mmap, sqlite3, struct, sys, tempfile
from pathlib import Path
import numpy as np
D='research/omega-native-open-blocker-001'
class Bad(ValueError): pass
def check(v,s):
    if not v: raise Bad(s)
def dump(p,j):
    p.write_text(json.dumps(j,indent=2,sort_keys=True,ensure_ascii=False)+'\n')
def pins(base):
    d=base/D/'map_factory_001'
    res={j['mp0_sha256']:j['label'] for f in sorted(d.glob('original_cd_*.json')) for j in [json.loads(f.read_text())]}
    res.setdefault('73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e','EUZ-2956')
    return res
U16=struct.Struct('<H'); P=struct.Struct('<ii')
def compact(seq):
    b=b''.join(P.pack(*p) for p in seq); return hashlib.sha256(b).digest()
def first_part(base,p,work):
    sys.path.insert(0,str(base/D/'map_factory_001'));import heldout_uk as h
    with p.open('rb') as fp: mm=mmap.mmap(fp.fileno(),0,access=mmap.ACCESS_READ)
    pin=hashlib.sha256(mm).hexdigest(); label=pins(base).get(pin);check(label,'unqualified member')
    class Image: decode=h.Image.decode
    im=Image();im.mp=mm
    n=struct.unpack_from('<I',mm,86)[0];check(n and n==U16.unpack_from(mm,112)[0],'directory sizes')
    im.rows=list(h.CAT.iter_unpack(mm[114:114+n*24]))
    span=sorted((entry[-3],entry[-3]+entry[-1]) for entry in im.rows)
    check(span[0][0]>=114+n*28 and span[-1][1]<=len(mm) and all(a[1]<=b[0] for a,b in zip(span,span[1:])),'parcel bounds')
    # Freeze design before examining other regions. Full ledger uses catalogue counts, not a shape flag to derive them.
    pick={k for i in range(48) for k in range((i*n)//48,min((i*n)//48+3,n))}
    c=collections.Counter(); bad=[0]*32; sc=collections.Counter(); c['parcels_total']=n
    file=work/(label+'.private.sqlite');check(not file.exists(),'refuse overwrite of private results')
    db=sqlite3.connect(file); db.executescript('pragma journal_mode=off; create table obs(p integer,e integer,g blob,ge blob,ends blob,ctx integer,length integer,mode integer,other integer,slotA integer,slotB integer,interior integer,degA integer,degB integer,word integer);')
    for k in range(n):
        raw=im.decode(k); table=list(h.PAIR.iter_unpack(raw[:44]));offs=[v[0] for v in table]+[len(raw)]
        check(offs[0]==46 and all(x<=y for x,y in zip(offs,offs[1:])),'sections unordered')
        ns=table[5][1]; nq=table[10][1];check(offs[6]-offs[5]==ns*14,'S5 extent')
        if nq:
            ix=np.frombuffer(raw,'<u2',count=nq+1,offset=offs[10]).astype('i4')
            check(ix[0]==2*(nq+1) and ix[-1]==len(raw)-offs[10] and ((np.diff(ix)%4)==0).all() and (np.diff(ix)>=0).all(),'S10 table')
            c['empty_S10_rows']+=int((np.diff(ix)==0).sum())
        else:
            width=len(raw)-offs[10]; first=U16.unpack_from(raw,offs[10])[0] if width>=2 else None
            c['zero_shape_catalogue_extent_'+str(width)+'_single_terminal_'+str(width==2 and first==2)]+=1
            c['zero_shape_catalogue_has_S5_'+str(bool(ns))]+=1
            check(U16.unpack_from(raw,44)[0]==width,'S10 declared extent')
        wf=np.ndarray((ns,),dtype='<u2',buffer=raw,offset=offs[5],strides=(14,)) if ns else np.empty(0,'<u2')
        hit=int(np.count_nonzero(wf&32768)); c['S5_rows']+=ns;c['S10_directory_rows']+=nq
        c['S10_cardinality_counterexample_parcels']+=int(hit!=nq)
        if ns>0 and nq in (0,ns):
            typ='no_S10' if nq==0 else 'all_S10';c[typ+'_parcels']+=1;c[typ+'_S5_rows']+=ns
            c[typ+'_individual_counterexamples']+=(hit if nq==0 else ns-hit)
        if k not in pick: continue
        c['sample_parcels']+=1
        for b in range(16):
            n1=int(np.count_nonzero(wf&(1<<b)))
            bad[b]+=int(n1!=nq);bad[16+b]+=int(ns-n1!=nq)
        head=memoryview(raw)[offs[4]:offs[5]];check(len(head)==10*table[4][1],'S4 extent')
        data=[]
        for e,f,val,word,path,u,v in h.parcel(im,k,checking=True):
            # Distinct fingerprints: exact ordered shape; canonical reversed shape only for leakage control.
            rev=tuple(reversed(path));g=compact(path); ge=g if path<=rev else compact(rev)
            ends=compact([min(path[0],path[-1]),max(path[0],path[-1])])
            a,b=(f>>12)&1,(f>>13)&1; ma=-1 if a else int(head[10*u]&15); mb=-1 if b else int(head[10*v]&15)
            data.append((k,e,g,ge,ends,(a<<1)|b,word,f & 0x4fff,val,u,v,len(path)-2,ma,mb, f))
            sc['rows']+=1;sc['with_interiors' if len(path)>2 else 'no_interiors']+=1
            sc['one_or_more_foreign' if a or b else 'both_local']+=1
        db.executemany('insert into obs values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',data)
    db.commit(); db.close();mm.close()
    out={'label':label,'member_sha256':pin,'scope':'all parcel S10 extents/cardinalities; field context on deterministic sample of 48 groups of three consecutive catalogue parcels','counts':dict(c),'sample_counts':dict(sc),'candidate_parcels_disagreeing_S10_catalogue':{('bit_' if i<16 else 'inverted_bit_')+str(i%16):v for i,v in enumerate(bad)}}; dump(work/(label+'.counts.json'),out)
    return out
def combine(work,out):
    meta=[json.loads(f.read_text()) for f in sorted(work.glob('*.counts.json'))];check(meta,'no measured inputs')
    tmp=tempfile.TemporaryDirectory(dir=work);db=sqlite3.connect(Path(tmp.name)/'join.private.sqlite');db.execute('pragma temp_store=file')
    db.execute('create table samples(edition,p,e,g,ge,ends,ctx,length,mode,other,slotA,slotB,interior,degA,degB,word)')
    for row in meta:
        key=row['label'];db.execute('attach ? as x',(str(work/(key+'.private.sqlite')),))
        db.execute('insert into samples select ?,* from x.obs',(key,));db.commit();db.execute('detach database x')
    db.executescript('create index geo on samples(ge);create index geo2 on samples(g);create index eidx on samples(ends);')
    # Assign all EUZ sample canonical geometry/endpoint pairs to training, regardless of side/orientation.
    train='EUZ-2956';check(any(v['label']==train for v in meta),'missing designated training edition')
    db.execute('create temp table t (ends blob primary key) without rowid');db.execute('insert or ignore into t select ends from samples where edition=?',(train,))
    db.execute('create temp view holdout as select * from samples s where edition!="EUZ-2956" and not exists(select 1 from t where t.ends=s.ends)')
    checks={}
    def count(q):
        return db.execute(q).fetchone()[0]
    def groups(keys,where,having):
        return count(f'select count(*) from (select {keys} from samples where {where} group by {keys} having {having})')
    tests=[
      ('same_ordered_path_different_unassigned_prefix','g','1','min(mode)!=max(mode) or min(other)!=max(other)'),
      ('same_ordered_path_length_locality_known_degrees_different_unassigned_prefix','g,length,ctx,degA,degB','1','min(mode)!=max(mode) or min(other)!=max(other)'),
      ('same_shape_context_distinct_editions','g','1','count(distinct edition)>1'),
      ('same_shape_distinct_editions_different_unassigned_prefix','g','1','count(distinct edition)>1 and (min(mode)!=max(mode) or min(other)!=max(other))'),
      ('same_endpoints_different_full_geometries','ends','1','count(distinct ge)>1'),
      ('same_length_locality_degree_shape_presence_but_different_unassigned_prefix','length,ctx,degA,degB,(interior>0)','1','min(mode)!=max(mode) or min(other)!=max(other)'),
      ('same_length_locality_degree_interiors_count_but_different_unassigned_prefix','length,ctx,degA,degB,interior','1','min(mode)!=max(mode) or min(other)!=max(other)'),
      ('same_length_locality_degree_shape_presence_but_different_geometry','length,ctx,degA,degB,(interior>0)','1','count(distinct ge)>1'),
      ('same_ordered_shape_opposite_locality_two_parcels_same_edition','edition,g','ctx in (1,2)','min(ctx)!=max(ctx) and min(p)!=max(p)'),
      ('same_ordered_shape_scope_metric_and_degrees_changed_local_slots','g,length,ctx,degA,degB','ctx=0','min(slotA)!=max(slotA) or min(slotB)!=max(slotB)'),
    ]
    for name,keys,w,h in tests:checks[name]=groups(keys,w,h)
    hs={}
    for (k,) in db.execute('select distinct edition from samples where edition!=? order by edition',(train,)):
        n=count("select count(*) from holdout where edition='%s'"%k)
        if n==0:hs[k]={'eligible':0};continue
        # Non-identifiable assignment control: swapping the first mixed pair does not change cardinality.
        hs[k]={'evaluated_sample_rows_after_training_endpoint_exclusion':n,'distinct_endpoint_pairs':count(f"select count(distinct ends) from holdout where edition='{k}'"),'removed_training_endpoint_pairs_rows':count(f"select count(*) from samples where edition='{k}'")-n,'straight':count(f"select count(*) from holdout where edition='{k}' and interior=0"),'with_positive_interior':count(f"select count(*) from holdout where edition='{k}' and interior>0")}
    # Explicit anti-leakage check; not just a split by physical indices.
    check(count('select count(*) from holdout join t using(ends)')==0,'training leakage')
    mixed=count('select count(*) from (select edition,p from samples group by edition,p having min(interior)=0 and max(interior)>0)')
    dump(out/'S5-DIFFERENTIAL-CORPUS-031.json',{'design':'Original ordinary cartographic S5/S10 only. Differential counts are counts of distinct observed groups, not proven OEM logical IDs. Same exact geometry alone does not prove road identity. Local degree=-1 means foreign and unknown. Only sampled parcel windows support group results.','originals':meta,'differential_group_counts':checks,'mixed_sample_parcels_where_swapping_one_straight_and_one_shaped_preserves_cardinality':mixed,'nonidentifiability':'Per-parcel shape counts alone do not assign positive membership row by row. Ordered bit/offset traversal is previously established decoder context. We emit only the negative, author-declared empty shape section in qualified straight LAB projections.'})
    dump(out/'S5-HOLDOUT-031.json',{'training':train,'holdouts':hs,'model':'previously established shape presence (bit 15) vs 31 alternatives; no learned parameters. Every member is pin-checked; overlapping undirected endpoint pairs from all training observations, including reversed rows/changed shapes, were removed from row-level holdouts. Exact within-sample independence of endpoint pairs from training only; not an IID/universal holdout.','remaining_shared_endpoint_pairs_with_training':0,'catalogue_cardinalities_separate_census':True,'unknown_prefix_model_promoted':False,'cross_edition_identity_proven':False,'interpretation':'Single-sided empty catalogue is externally determined; mixed-parcel rank parsed by previously established bit 15 is not independent ground truth. Reject using the circular mixed-row count as a positive per-edge OEM test.'})
    db.close();tmp.cleanup()
if __name__=='__main__':
    q=argparse.ArgumentParser();q.add_argument('mode',choices=['scan','combine']);q.add_argument('base',type=Path);q.add_argument('work',type=Path);q.add_argument('path',type=Path);a=q.parse_args()
    if a.mode=='scan':first_part(a.base,a.path,a.work)
    else:combine(a.work,a.path)
