"""Local read-only reciprocal key proof; projected indexes are not serialized."""
import sys,runpy,io,contextlib,json,hashlib,collections
from pathlib import Path
planner,ledgerfile,*args=sys.argv[1:]
sys.argv=[planner,*args]
with contextlib.redirect_stdout(io.StringIO()):
    P=runpy.run_path(planner)
L=json.loads(Path(ledgerfile).read_bytes())
B=L['physical_binding']
rows=B['private_occurrence_rows']
city=L['candidate_sha256']
def digest(data):return hashlib.sha256(data).hexdigest()
def stable(x):return json.dumps(x,separators=(',',':')).encode()
assert B['binding_sha256']==digest(stable([city,'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52',rows]))
gs=P['gs']; remap=P['old_remap']; added=P['projected']
owners={}
for way,i,name,u,v,a,b,mm,word,reps in rows:
    for n,k in ((u,tuple(a)),(v,tuple(b))):
        assert owners.setdefault(n,k)==k and k[1] in gs[k[0]]['nodes']
assert len(owners)==len(set(owners.values()))==101299
assert all(owners[n]==k for n,k in P['anchor'].items())
future={n:remap.get(k,k) for n,k in owners.items()}
for n,k in added.items(): assert future.setdefault(n,k)==k
assert len(set(future.values()))==len(future)
inverse={k:n for n,k in future.items()}
pairs=0; proof=[]; projected_pair_ids=set()
for way,i,name,u,v,a,b,mm,word,reps in rows:
    if len(reps)!=2:continue
    pairs+=1; changed=[]
    assert {p for p,*_ in reps}=={a[0],b[0]}
    qtuple=tuple(sorted((future[u],future[v])))
    assert qtuple not in projected_pair_ids
    projected_pair_ids.add(qtuple)
    for p,eid,forward,local in reps:
        o,f=(u,v) if local==[u] else (v,u)
        assert local==[o] and owners[o][0]==p and owners[f][0]!=p
        g=gs[p];e=g['edges'][eid]
        op,fp=(u,v) if forward else (v,u)
        for (foreign,slot),node in zip(e['ends'],(op,fp),strict=True):
            assert bool(foreign)==(node==f)
            if foreign:
                pf,hf=owners[f]
                assert tuple(g['secondary'][slot])==tuple(gs[pf]['coordinates'][hf])
                assert inverse[future[f]]==f
            else:assert owners[o]==(p,slot) and eid in g['nodes'][slot]['refs']
        assert e['length_word']==word
        if future[f]!=owners[f]:
            wrong=inverse.get(owners[f])
            assert wrong!=f
            changed.append([p,eid,owners[o],owners[f],future[o],future[f],wrong is not None])
    if changed:proof.append([way,i,u,v,word,changed])
assert pairs==1527 and sum(len(r[-1]) for r in proof)==573
newpairs={tuple(sorted((future[a],future[b]))) for a,b in P['add'].values()}
assert len(newpairs)==167 and not (newpairs & projected_pair_ids)
out=Path(ledgerfile).with_name('remap.private.json')
out.write_bytes(stable(proof))
print(json.dumps(dict(release='NO_GO',scope='canonical reciprocal S5 byte/readback + projected Source-ID keys; not serialized',mp0_sha256=city,ledger_sha256=B['binding_sha256'],canonical_pairs_checked=pairs,affected_distinct_pairs=len(proof),affected_directed_witnesses=573,stale_key_aliases=sum(row[-1] for w in proof for row in w[-1]),stale_key_negative_rejected=573,projected_nodes=len(future),new_edges_integrated=0,private_witness_sha256=digest(out.read_bytes())),indent=2))
