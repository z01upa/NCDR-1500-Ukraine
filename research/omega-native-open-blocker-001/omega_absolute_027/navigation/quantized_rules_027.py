"""Count exact typed graph overlap with collapsed FEA strokes (not permission or native rule coding)."""
import argparse,collections,hashlib,json,sqlite3
from pathlib import Path
def pin(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(db,holds,ledger,expected):
    ex=json.loads(Path(expected).read_bytes())
    if pin(ledger)!=ex['ledger_sha256']:raise ValueError('wrong O26 source automaton ledger')
    c=sqlite3.connect(Path(db).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    try:
        meta=dict(c.execute('select k,v from meta'));registry={}
        if ex['source_sha256']!=meta['source_sha256'] or ex['geometry_sha256']!=meta['geometry_sha256']:raise ValueError('different source or geometry')
        q="select key,a,b,way_id,ax,ay,bx,by from segments"
        def nearest(n):
            q,r=divmod(n,100);return q+(r>50 or (r==50 and q%2==1))
        for k,a,b,w,x,y,u,v in c.execute(q):
            if (nearest(x),nearest(y))==(nearest(u),nearest(v)):registry[k]=(a,b,w)
        with Path(holds).open() as f:wire=[json.loads(line) for line in f]
        if sorted(wire)!=sorted([k,'COLLAPSED_E5'] for k in registry):raise ValueError('FEA holds vs source E5 projection')
        cn={a for a,b,w in registry.values()}|{b for a,b,w in registry.values()};cw={w for a,b,w in registry.values()}
        counts=collections.Counter();groups=collections.defaultdict(collections.Counter);touch=hashlib.sha256();bound_held=set();group_rows=0
        with Path(ledger).open() as f:
            for line in f:
                r=json.loads(line);rid=r['source_relation'];reason=r['source_binding'];direct=r['ordered_edges'] or []
                toks=[k[:-1] for k in direct]
                mem=list(c.execute('select kind,id,role from members where relation_id=? order by ordinal',(rid,)))
                wroles={role for t,mid,role in mem if t=='way' and mid in cw}
                vnodes={mid for t,mid,role in mem if t=='node' and role=='via' and mid in cn}
                typed_touch=False; exact=sorted(set(toks)&set(registry))
                for key in set(toks):
                    row=c.execute('select a,b from segments where key=?',(key,)).fetchone()
                    if row is None:raise ValueError('bound source segment missing')
                    typed_touch|=bool(set(row)&cn)
                overlap=dict(bound=bool(toks),exact_collapsed_leg=bool(exact),any_bound_leg_touches_typed_node=typed_touch,
                             via_node_touches_collapsed_endpoint=bool(vnodes),member_way_has_collapse=bool(wroles))
                group='bound_via_way' if reason=='BOUND_ORDERED_VIA_WAY' else 'bound_via_node' if reason=='BOUND_VIA_NODE' else 'source_held'
                gx=groups[group];gx['relations']+=1;group_rows+=1
                for flag,yes in overlap.items():gx[flag]+=int(yes)
                for role in sorted(wroles):gx['member_'+role+'_way_has_collapse']+=1
                if exact:bound_held.update(exact)
                touch.update((json.dumps([rid,group,overlap,exact,sorted(wroles)],sort_keys=True,separators=(',',':'))+'\n').encode())
        if group_rows!=ex['relation_count'] or sum(groups[g]['relations'] for g in groups if g.startswith('bound'))!=ex['bound']:raise ValueError('incomplete source rule census')
        return dict(schema='o27/collapse-impact/1',profile=meta['profile'],collapsed_logical_segments=len(registry),collapsed_zero_length_e7=sum(1 for k in registry if c.execute('select ax=bx and ay=by from segments where key=?',(k,)).fetchone()[0]),distinct_collapsed_nodes=len(cn),distinct_affected_ways=len(cw),distinct_collapse_legs_in_bound_rules=len(bound_held),groups={k:dict(v) for k,v in groups.items()},source_automaton_ledger_sha256=ex['ledger_sha256'],impact_ledger_sha256=touch.hexdigest(),consequence='Quantization suppresses only drawing; incidence and source rules are not removed or collapsed. Way-level overlap is not a controlled turn or traversal.',permissions_added=0,oem_encoding=False)
    finally:c.close()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('geometry');p.add_argument('fea_holds');p.add_argument('private_joint_ledger');p.add_argument('reference_joint_receipt');a=p.parse_args();print(json.dumps(run(a.geometry,a.fea_holds,a.private_joint_ledger,a.reference_joint_receipt),sort_keys=True,indent=2))
