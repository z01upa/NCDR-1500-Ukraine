"""Source-keyed counterfactual feasibility test. No traffic permission or emission."""
import csv,hashlib,json,sys
from decimal import Decimal
from collections import Counter,defaultdict
from pathlib import Path
from vincenty import metres
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def simulate(missing,previous,combined,blob):
    check=lambda p:hashlib.sha256(p).hexdigest()
    if check(missing)!='35ebf603bf9b1e25fa0c0e5491676f0606a37280f10d6d66479d048cf5479c19':raise ValueError('wrong omission list')
    c=json.loads(combined)
    if check(previous)!=c['geometry_receipt_sha256'] or check(blob)!=c['candidate_sha256'] or check(blob)!='06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1':raise ValueError('mixed revisions')
    old=json.loads(previous)['report']['source']
    kept={(w,i):(a,b) for w,i,a,b in old['retained_way_segment_node_ids']}
    kept.update({(w,i):(a,b) for w,i,a,b,*_ in c['restored_source_incidence']})
    xy={}; edges={}; hi={}; key=lambda x:tuple(round(z*100000) for z in xy[x])
    for r in csv.DictReader(missing.decode('utf-8-sig').splitlines()):
        k=int(r['way_id']),int(r['segment_index_0'])
        a,b=[int(r['node_'+t]) for t in 'ab']
        for n,t in zip((a,b),'ab'):
            pt=tuple(Decimal(r[f+'_'+t]) for f in ('lon','lat'))
            if xy.setdefault(n,pt)!=pt:raise ValueError('node conflict')
        (hi if r['reason_code'].endswith('degree_above_4') else edges)[k]=a,b
    all_edges={**kept,**hi,**edges}
    assert len(all_edges)==109881 and len(kept)==109444
    degree=lambda pairs:Counter(n for pair in pairs.values() for n in set(pair))
    orig=degree(all_edges)
    def fates(pairs):
        d=degree(pairs)
        parent={n:n for n in d}
        def root(n):
            while n!=parent[n]:
                parent[n]=parent[parent[n]]; n=parent[n]
            return n
        for a,b in pairs.values():parent[root(a)]=root(b)
        return dict(nodes=len(d),edges=len(pairs),components=len({root(n) for n in d}),dead_ends=sum(v==1 and orig[n]>1 for n,v in d.items()),deficit=sum(orig[n]!=v for n,v in d.items()))
    _,rows,_,z=parts(blob)
    domains=defaultdict(list)
    for i,(r,v) in enumerate(zip(rows,z,strict=True)):
        g=read(inflate(v,r[5]))
        for x in g['coordinates']: domains[tuple(x)].append(i)
    touched=defaultdict(set)
    xy_to_ns=defaultdict(set)
    for a,b in edges.values():
        touched[a].add(b); touched[b].add(a)
        for n in (a,b):xy_to_ns[key(n)].add(n)
    for ns in xy_to_ns.values():
        for n in ns:touched[n].update(ns)
    pending=set(touched); groups=Counter(); added={}; direct=Counter(); connected=degree(kept)
    while pending:
        todo=[min(pending)]; members=set()
        while todo:
            n=todo.pop()
            if n not in pending:continue
            pending.remove(n);members.add(n);todo.extend(touched[n])
        items={k:(a,b) for k,(a,b) in edges.items() if a in members}
        hits=[domains[key(n)] for n in members if n in connected]
        anchors={p for q in hits for p in q}
        words=[]
        for a,b in items.values():
            mm=round(1000*metres(xy[a],xy[b])); w=(mm*3937+600000)//1200000
            if key(a)==key(b):direct['same_source' if not mm else 'zero_word' if not w else 'positive_word']+=1
            words.append(w)
        if not all(words):why='zero_metric_word_in_group'
        elif max(orig[n] for n in members)>4:why='high_degree'
        elif not hits or any(len(q)!=1 for q in hits) or len(anchors)!=1:why='ambiguous_parcel'
        else:
            p=next(iter(anchors)); x,y,X,Y=rows[p][:4]
            if not all(x<=key(n)[0]<=X and y<=key(n)[1]<=Y for n in members):why='outside_owner_bbox'
            else:
                why='positive_metric_single_owner'
                added.update(items)
        groups[why]+=len(items)
    return dict(candidate_sha256=check(blob),status='NO_GO',scope='source-only topology what-if; no parcel emission or transport claim',
                source=fates(all_edges),baseline=fates(kept),high_degree_only_hypothesis=fates({**kept,**hi}),
                quantized_group_sizes_by_reason=groups,direct_collapsed_lengths=direct,
                positive_local_hypothesis=fates({**kept,**added}),conditional_source_keys=sorted(added))
if __name__=='__main__':print(json.dumps(simulate(*(Path(f).read_bytes() for f in sys.argv[1:])),sort_keys=True,indent=2))
