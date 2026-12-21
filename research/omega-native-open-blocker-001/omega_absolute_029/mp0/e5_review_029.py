"""Local reproducible per-occurrence analysis. Publish only aggregates, never a map of cut edges."""
import argparse,collections,contextlib,hashlib,itertools,json,sqlite3,sys
from pathlib import Path
from dated_mp0_029 import D,dump,fp,need,ro,setup
from historical_029 import round_div
PIN='17c8c86f2f5fb3178fd892219fb5bf8ef8dbd8975d9026c06559a269bd120330'
LPIN='f5c1460522261f24e0b6fbeec0de5acffd1b66932f07a4e270007539c728dc35'
def quotient_trial(graph,start,end,exc):
    """Shortest number of other collapsed links needed AFTER contraction (not a driving path)."""
    seen={start:0};d=collections.deque([start])
    while d:
        at=d.popleft()
        for edge,other in graph[at]:
            if edge!=exc and other not in seen:seen[other]=seen[at]+1;d.append(other)
    return seen
def run(base,geo,rules,folder):
    from collections import Counter,defaultdict
    need(fp(geo)==PIN and fp(rules)==LPIN,'wrong geometry or source-history ledger')
    sys.path.insert(0,str(Path(base)/D/'omega_absolute_028/topology'));from e5_topology_028 import Components,impacts
    out=Path(folder);out.mkdir(parents=True,exist_ok=True);held=[];roots=Components();full=Components();source_degree=Counter()
    with contextlib.closing(sqlite3.connect(ro(geo),uri=True)) as s:
        for key,w,ordinal,a,b,x,y,z,t,length_mm in s.execute('select key,way_id,ordinal,a,b,ax,ay,bx,by,length_mm from segments order by key'):
            roots.root(a);roots.root(b);full.add(a,b);source_degree.update((a,b))
            if (round_div(x),round_div(y))==(round_div(z),round_div(t)):held.append(dict(key=key,way=w,ordinal=ordinal,typed_endpoints=[a,b],e7=[[x,y],[z,t]],source_mm=length_mm))
            else:roots.add(a,b)
        keys={r['key'] for r in held};target={j for r in held for j in r['typed_endpoints']};adj=defaultdict(list);g=defaultdict(list);wayids={r['way'] for r in held}
        for k,a,b in s.execute('select key,a,b from segments'):
            if a in target:adj[a].append(k)
            if b in target:adj[b].append(k)
        tags={w:json.loads(t) for w,t in s.execute('select id,tags from ways') if w in wayids}
        for r in held:
            a,b=(roots.root(v) for v in r['typed_endpoints']);g[a].append((r['key'],b));g[b].append((r['key'],a))
        memberships=defaultdict(list)
        for rel,i,kind,id,role,state in s.execute('select relation_id,ordinal,kind,id,role,state from members order by relation_id,ordinal'):
            if (kind=='way' and id in wayids) or (kind=='node' and id in target):memberships[kind,id].append([rel,i,role,state])
        historical_oracle=impacts(s.execute('select key,a,b,ax,ay,bx,by from segments order by key'))
        tiles={(x,y):i for i,x,y in s.execute('select id,x,y from parcels')}
    # Both endpoints, even previously unplaced isolated ends, can be carried by separately
    # typed ordinary S0 coordinate slots. This is NOT a positive-length or even a full S5.
    mod,n,xy,rq,_=setup(base);read=n.support('h26');pg=defaultdict(dict)
    for occ in held:
        for node,(x,y) in zip(occ['typed_endpoints'],occ['e7']):
            tile=tiles[x//50000,y//50000];entry=(rq(x),rq(y))
            need(pg[tile].setdefault(node,entry)==entry,'inconsistent point ID')
    places={};extfile=out/'E5-ORDINARY-S0.NON_DRIVABLE.bin';pageinfo=[];cntsame=0
    with extfile.open('wb') as wf:
        for tile,nodes in sorted(pg.items()):
            ordered=sorted(nodes,key=lambda node:(nodes[node],node));coords=[nodes[i] for i in ordered]
            off=wf.tell();buf=xy(coords,False,4096);wf.write(buf)
            pageinfo.append([tile,off,len(buf),len(coords)])
            cntsame+=sum(q>1 for q in Counter(coords).values())
            for i,node in enumerate(ordered):places[node]=(tile,i)
    with extfile.open('rb') as vf:
        for tile,off,size,num in pageinfo:
            vf.seek(off);decoded=read.xy_section(vf.read(size),num,False)
            for node,coord in pg[tile].items():
                pt,slot=places[node];need(pt==tile and decoded[slot]==coord,'S0 changed coordinate')
    for occ in held:
        aa,bb=occ['typed_endpoints'];pa,pb=places[aa],places[bb]
        need(aa!=bb and pa!=pb,'physical typed S0s collapsed into a single identity')
        occ['ordinary_s0_slots']=[pa,pb]
    (out/'E5-ORDINARY-S0-INDEX.NON_DRIVABLE.json').write_text(dump(pageinfo)+'\n')
    physical_points=dict(typed_nodes=len(places),coordinate_pages=len(pg),coincident_xy_groups=cntsame,
                         encoded_bytes=extfile.stat().st_size,stream_sha256=fp(extfile),
                         complete_s4_s5=False,scope='Ordinary local coordinate streams only. Two source IDs never share a slot. No edge length or crossing authority.')
    seqrefs=defaultdict(list)
    for ln in open(rules):
        r=json.loads(ln)
        for i,t in enumerate(r['ordered_edges'] or []):
            if t[:-1] in keys:seqrefs[t[:-1]].append([r['source_relation'],i,t[-1],r['source_binding']])
    counts=Counter();exact=Counter();spans=Counter();seq=Counter();flags=Counter();bridge=[];rows=[]
    orig=hashlib.sha256()
    for r in held:
        k=r['key'];ta,tb=r['typed_endpoints'];a,b=roots.root(ta),roots.root(tb);same_e7=r['e7'][0]==r['e7'][1]
        ext=quotient_trial(g,a,b,k);hops=ext.get(b)
        if hops is None:
            status='BRIDGE_IN_FULL_UNDIRECTED_SOURCE'
            cut_a=sum(roots.size[j] for j in ext);sz=full.size[full.root(ta)];cut_b=sz-cut_a
            need(cut_a>0 and cut_b>0 and full.root(ta)==full.root(tb),'bad split sizes')
            cuts=sorted((cut_a,cut_b));bsize=cuts[0]
            spans['1' if bsize==1 else '2..10' if bsize<=10 else '11..100' if bsize<=100 else '>100']+=1
        else:status='ALTERNATE_PATH_WITHOUT_ANY_E5_HOLD' if not hops else 'ALTERNATE_PATH_REQUIRES_OTHER_E5_HOLD';cuts=None
        counts[status]+=1;exact[str(same_e7).lower()]+=1
        if seqrefs[k]:seq['distinct_collapsed_edges_in_ordered_rule']+=1;seq['ordered_appearances']+=len(seqrefs[k])
        tt=tags[r['way']];roadlevel={name:tt.get(name) for name in ('highway','bridge','tunnel','layer','level','oneway','access','vehicle','motor_vehicle','motorcar') if name in tt}
        for tag in ('bridge','tunnel','layer','level'):flags[tag]+=int(tag in tt)
        r.update(source_degree=[source_degree[ta],source_degree[tb]],other_incident_edges=[sorted(v for v in adj[nd] if v!=k) for nd in (ta,tb)],way_context=roadlevel,retained_endpoint_same_component=a==b,impact=status,minimum_other_held_links_after_contraction=hops,undirected_cut_node_counts=cuts,member_mentions=sorted(memberships['way',r['way']]+memberships['node',ta]+memberships['node',tb]),ordered_rule_occurrences=seqrefs[k],drawing='NO_NONZERO_E5_STROKE',physical_s5='HELD_NO_SUPPORTED_NONZERO_S5_METRIC_OR_COINCIDENT_S5_CONTRACT',logical_edge_retained=True,road_permission=None)
        rows.append(r)
        if cuts is not None:bridge.append(r)
        orig.update((json.dumps([k,same_e7,status],separators=(',',':'))+'\n').encode())
    need(historical_oracle['held_classification_sha256']==orig.hexdigest() and len(full.size)==historical_oracle['full_source_components'] and len(roots.size)==historical_oracle['retained_only_components'],'independent oracle mismatch')
    def save(name,data):
        p=out/name;p.write_text(''.join(dump(row)+'\n' for row in data));return fp(p)
    ring=dict(schema='029/e5/private-review/1',geometry_pin=PIN,joint_rules_pin=LPIN,ordinary_s0_physical_witness=physical_points,collapsed=len(rows),critical=len(bridge),original_source_components=len(full.size),counterfactual_without_collapsed=len(roots.size),counts=dict(counts),source_e7_identical=exact,comparison_to_028_per_edge=orig.hexdigest(),ordered_rule_counts=dict(seq),special_tags_nonexclusive=dict(flags),bridge_cut_smaller_component_buckets=dict(spans),source_edge_deletions=0,quantity_of_accepted_zero_chord_S5=0,new_road_permissions=0,native_transitions=0,private_all_sha256=save('E5-TOPOLOGY-594.NON_DRIVABLE.jsonl',rows),private_bridges_sha256=save('CRITICAL-BRIDGES-97.NON_DRIVABLE.jsonl',bridge),scope='Undirected typed source only, not permitted directions, road options or physical crossings. Labels and per-edge identities stay local.')
    return ring
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('base','geometry','source_rules','private_out'):p.add_argument(k,type=Path)
    a=p.parse_args();print(json.dumps(run(*vars(a).values()),sort_keys=True,indent=2))
