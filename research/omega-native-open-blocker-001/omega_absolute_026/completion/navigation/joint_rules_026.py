"""Merge selected source relation policies into one history automaton; NO routes or permissions.
Writes optional PRIVATE edge-level ledger, public summary only by default."""
from pathlib import Path
from collections import Counter,defaultdict
from contextlib import closing
import argparse,hashlib,json,sqlite3,sys
from semantic_machine_026 import compile_policy,enc,pin,persist
def run(base,geom,ledger=None,store=None):
    sys.path.insert(0,str(Path(base)/'research/omega-native-open-blocker-001/omega_absolute_025/navigation'))
    from source_policy import compile_from_db
    from oracle import validate
    p={'schema':'omega025/edge-policy/1','coverage_complete':False,'edges':[],'rules':[],'holds':[]}
    edges={};unknown=[];by=defaultdict(list);holds=defaultdict(list);counts=Counter();pinrows=hashlib.sha256()
    with closing(sqlite3.connect(Path(geom).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('pragma temp_store=FILE')
        # One local transient reverse index, not R scans of the whole physical table.
        db.execute('create temp table keyed(key text,parcel int,slot int,copy int,primary key(key,parcel,slot)) without rowid')
        db.execute('begin');db.execute('insert into keyed select key,parcel,slot,copy from physical');m=dict(db.execute('select k,v from meta'))
        f=Path(ledger).open('x') if ledger else None
        try:
            for rid, in db.execute('select id from restrictions order by id'):
                item=compile_from_db(db,rid);d=item['binding']['disposition'];counts[d]+=1
                for e in item['edges']:
                    k=e['key']
                    if k in edges and edges[k]!=e:raise ValueError('edition or projected edge state conflict')
                    edges[k]=e
                physical=[];ordered=None
                for r in item['rules']:
                    ordered=r['ordered_edges'];p['rules'].append(r);by[ordered[0]].append(r)
                    for k in ordered:
                        out=list(db.execute('select parcel,slot,copy from keyed where key=? order by parcel,slot',(k[:-1],)))
                        if not out:raise ValueError('a bound directed edge has no neutral slot')
                        physical.append(out)
                for h in item['holds']:
                    p['holds'].append(h)
                    for e in h['edges']:holds[e].append(h)
                if not item['rules'] and not item['holds']:unknown.append(rid)
                record=dict(source_relation=rid,source_tags=json.loads(db.execute('select tags from restrictions where id=?',(rid,)).fetchone()[0]),source_binding=d,ordered_edges=ordered,neutral_physical_slots=physical,history_edges=(len(ordered)-1 if ordered else None),oem_encoding=False,native_s5_mapping=None)
                b=enc(record);pinrows.update(b)
                if f:f.write(b.decode())
        finally:
            if f:f.close()
    p['edges']=sorted(edges.values(),key=lambda e:e['key'])
    top,mach=compile_policy(p);nodes=mach['nodes']; heldkeys=set(mach['holds'])
    # Independent compiled check on complete internally connected chains; no route search.
    def compiled(seq):
        state=0;blocked=False;conflicts=0
        for k in seq:
            dest,fail,req,ban=nodes[state]
            if len(req)>1 or set(req).intersection(ban):conflicts+=1
            elif (req and k not in req) or k in ban:blocked=True
            if edges[k]['status']=='DENY':blocked=True
            while state and k not in nodes[state][0]:state=nodes[state][1]
            state=nodes[state][0].get(k,0)
        return 'BLOCKED' if blocked else 'HELD',conflicts
    tally=Counter();disjoint=Counter()
    for r in p['rules']:
        seq=r['ordered_edges'];req={'schema':'omega025/sequence/1','complete_history':True,'legs':[dict(edge=k,start=0,end=1000000) for k in seq]}
        # A baseline list-evaluator cannot activate a rule whose first edge is absent from this sequence.
        rules={a['id']:a for k in seq for a in by[k]}
        hs={h['id']:h for k in seq for h in holds[k]};ks=set(seq)
        for a in rules.values():ks.update(a['ordered_edges'])
        projected=dict(p,rules=list(rules.values()),holds=[dict(h,edges=sorted(set(h['edges'])&ks)) for h in hs.values()],edges=[edges[k] for k in sorted(ks)])
        expected=validate(projected,req);result,conflicts=compiled(seq)
        if result!=expected['status']:raise ValueError('overlap causes oracle discrepancy')
        tally[result]+=1
        disjoint['cross_rule_candidates']+=int(len(rules)>1)
        disjoint['touches_held_source_relation']+=int(any(k in heldkeys for k in seq))
        disjoint['active_rule_conflict']+=int(bool(conflicts))
    saved=persist(p,store) if store else None
    if saved and (saved['typed_topology']['sha256']!=pin(enc(top)) or saved['logical_policy']['sha256']!=pin(enc(mach))):raise ValueError('store-vs-compiled mismatch')
    return dict(schema='omega026/joint-source-machine/1',stored_components=saved,profile=m['profile'],source_sha256=m['source_sha256'],geometry_sha256=m['geometry_sha256'],relation_count=sum(counts.values()),blocked_by_reason=dict(counts),bound=len(p['rules']),unbound=sum(counts.values())-len(p['rules']),unlocalizable_held=len(unknown),referenced_directed_edges=len(edges),prefix_states=len(nodes),results=dict(tally),interactions=dict(disjoint),ledger_sha256=pinrows.hexdigest(),topology_sha256=pin(enc(top)),machine_sha256=pin(enc(mach)),scope='Source-only logical automaton on selected restriction members. Coverage incomplete even without an explicit hold. No open road, native identity or real route.',road_permissions=0,native_encoding=False)
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('base');a.add_argument('geometry');a.add_argument('--private-ledger');a.add_argument('--private-store');z=a.parse_args()
    print(json.dumps(run(z.base,z.geometry,z.private_ledger,z.private_store),indent=2,sort_keys=True))
