"""Classify all E5 collapses against exact O25 E7 geometry. Never join typed nodes."""
import argparse, collections, contextlib, json
from pathlib import Path
from scale_fields_027 import readonly,core,qualify,dump,must
def audit(base,geo):
    n=core(base);fp,ex=qualify(n,geo);db=readonly(geo)
    with contextlib.closing(db):
        db.create_function('e5',1,n.e5,deterministic=True)
        db.execute('create temp table short as select key,way_id,a,b,ax,ay,bx,by,length_mm from segments where e5(ax)=e5(bx) and e5(ay)=e5(by)')
        db.execute('create temp table ends(id integer primary key)');db.execute('insert into ends select a from short union select b from short')
        touching=collections.defaultdict(set);deg=collections.Counter()
        for a,b,w in db.execute('select a,b,way_id from segments where a in ends or b in ends'):
            for node in (a,b):touching[node].add(w);deg[node]+=1
        tags={w:json.loads(t) for w,t in db.execute('select id,tags from ways')}
        rways=collections.defaultdict(set);rnodes=collections.defaultdict(set)
        for rel,kind,i in db.execute('select relation_id,kind,id from members'):
            if kind=='way':rways[i].add(rel)
            elif kind=='node':rnodes[i].add(rel)
        def levels(id):
            return {tuple(tags[w].get(k,'') for k in ('layer','level','bridge','tunnel')) for w in touching[id]}
        counts=collections.Counter();features=collections.Counter();lens=[];relations=set();node_rels=set();ways=set()
        for k,w,a,b,ax,ay,bx,by,mm in db.execute('select * from short'):
            counts['total']+=1;ways.add(w);lens.append(mm)
            counts['distinct_node_ids' if a!=b else 'same_node_id']+=1
            counts['distinct_exact_e7' if (ax,ay)!=(bx,by) else 'coincident_exact_e7']+=1
            counts['junction_at_one_or_both_source_ends' if max(deg[a],deg[b])>2 else 'no_incidence_degree_above_two']+=1
            if (deg[a],deg[b]).count(1):counts['one_or_more_source_dead_ends']+=1
            if levels(a)!=levels(b):counts['different_incident_way_layer_or_structure_signatures']+=1
            if any(tags[w].get(t) for t in ('layer','level','bridge','tunnel')):counts['explicit_structure_or_level_on_way']+=1
            for t in ('oneway','barrier','access','vehicle','motor_vehicle','motorcar','layer','level','bridge','tunnel'):
                if t in tags[w]:features[t]+=1
            if rways[w]:counts['restriction_mentions_owning_way_not_proof_of_edge_binding']+=1;relations.update(rways[w])
            if rnodes[a]|rnodes[b]:counts['restriction_directly_mentions_endpoint_node']+=1;node_rels.update(rnodes[a]|rnodes[b])
        return {'geometry_sha256':fp,'profile':ex['profile'],'source_sha256':ex['source_sha256'],'counts':dict(counts),'distinct_incident_restrictions_by_way':len(relations),'distinct_incident_restrictions_by_node':len(node_rels),'distinct_ways':len(ways),'tag_presence_on_owning_way':dict(features),'source_length_mm_range':[min(lens),max(lens)] if lens else [],'disposition':'RETAIN_ALL_LOGICAL_IDENTITIES; WITHHOLD_COLLAPSED_PHYSICAL_EDGES','physical_permission_count':0,'s4_merge':False,'short_nonzero_oem_metric_or_graphic_contraction':'NOT ESTABLISHED; no coordinate displacement or joining','note':'Every held link is topologically distinct if its source IDs differ; degree and incident structure tags are evidence, not proof of level separation, route use or permission. Counts overlap.'}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base');p.add_argument('geometry');a=p.parse_args();print(dump(audit(a.base,a.geometry)).decode(),end='')
