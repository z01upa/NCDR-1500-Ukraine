"""Independent directed-geometry witness from the original O23 source refs, not the geometry SQL tables."""
import argparse, hashlib,itertools,json,re,sqlite3
from contextlib import closing
from pathlib import Path
from source_policy import compile_from_db
def ro(path):return sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)
def must(v,msg):
    if not v:raise ValueError(msg)
def check(src,policy):
    rid=policy['binding']['relation_id'];r,=policy['rules']
    tags=json.loads(src.execute("SELECT tags FROM objects WHERE kind='relation' AND id=?",(rid,)).fetchone()[0])
    must(tags['type']=='restriction' and tags['restriction'].startswith({'NO':'no_','ONLY':'only_'}[r['mode']]),'source rule mismatch')
    refs=list(src.execute("SELECT role,target_kind,target_id FROM refs WHERE owner_kind='relation' AND owner_id=? ORDER BY ordinal",(rid,)))
    f,=[n for role,k,n in refs if role=='from' and k=='way'];t,=[n for role,k,n in refs if role=='to' and k=='way']
    via=[n for role,k,n in refs if role=='via' and k=='way']; via_nodes=[n for role,k,n in refs if role=='via' and k=='node']
    vectors=[]
    for token in r['ordered_edges']:
        m=re.fullmatch(r'w(\d+):n(\d+)>n(\d+)#(\d+)([+-])',token);must(m,'unknown logical segment key')
        w,a,b,occ=map(int,m.groups()[:4]);must(occ==1,'ambiguous occurrence');x,y=(a,b) if m[5]=='+' else (b,a)
        vectors.append((w,x,y))
    groups=[(w,list(q)) for w,q in itertools.groupby(vectors,key=lambda t:t[0])]
    must([w for w,q in groups]==[f,*via,t],'way role order mismatch')
    must(all(p[2]==q[1] for p,q in zip(vectors,vectors[1:])),'source path disconnect')
    for i,(w,ds) in enumerate(groups):
        ns=[x[0] for x in src.execute("SELECT target_id FROM refs WHERE owner_kind='way' AND owner_id=? AND target_kind='node' ORDER BY ordinal",(w,))]
        seq=[ds[0][1],*(q[2] for q in ds)]
        must(len(ns)==len(set(ns)) and len(ns)>=2 and (seq==ns or seq==ns[::-1]) if 0<i<len(groups)-1 else len(seq)==2 and (
             seq in ([ns[-2],ns[-1]],[ns[1],ns[0]]) if i==0 else seq in ([ns[0],ns[1]],[ns[-1],ns[-2]])),'segment orientation/end or full via traversal mismatch')
    if via_nodes:must(via_nodes==[vectors[0][2]],'via-node role mismatch')
    return len(vectors)
def audit(index,geometry):
    with closing(ro(index)) as src,closing(ro(geometry)) as g:
        src.execute('BEGIN');g.execute('BEGIN');m=dict(g.execute('SELECT k,v FROM meta'))
        pin=json.loads(src.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])
        must(m['source_sha256']==pin['source_sha256'] and m['source_index_sha256']==pin['index_sha256'],'edition mismatch')
        n=k=via=mutated=0;h=hashlib.sha256()
        for (rid,) in g.execute('SELECT id FROM restrictions ORDER BY id'):
            p=compile_from_db(g,rid)
            if not p['rules']:continue
            r=p['rules'][0];v=check(src,p);n+=1;k+=v;via+=p['binding']['disposition']=='BOUND_ORDERED_VIA_WAY'
            h.update((str(rid)+' '+str(v)+' '+' '.join(r['ordered_edges'])+'\n').encode())
            if p['binding']['disposition']=='BOUND_ORDERED_VIA_WAY':
                orig=r['ordered_edges'];r['ordered_edges']=[orig[0],*orig[2:]]
                try:check(src,p)
                except ValueError:mutated+=1
                else:raise ValueError('removing a via segment was accepted')
        return dict(profile=m['profile'],source_sha256=m['source_sha256'],geometry_sha256=m['geometry_sha256'],rules_checked=n,directed_edges_checked=k,ordered_via_way_checked=via,removed_via_segment_rejected=mutated,sequence_summary_sha256=h.hexdigest(),accepted_real_routes=0)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('index');p.add_argument('geometry');a=p.parse_args()
    print(json.dumps(audit(a.index,a.geometry),sort_keys=True))
