"""OSM XML -> laboratory-only topology. No driving permissions or native route claim."""
from pathlib import Path
from collections import Counter, defaultdict
from decimal import Decimal
import argparse, json
import xml.etree.ElementTree as ET
from prometheus_geometry import need,sha,canon,link,container,plan,readback

ROADS=set("motorway trunk primary secondary tertiary residential living_street unclassified service road motorway_link trunk_link primary_link secondary_link tertiary_link".split())
SUFFIX=".NON_DRIVABLE_FIXTURE.mp0lab"

def derive(raw,bbox=None,*,lab_long_s4=False,lab_coincident_s0=False):
    need(b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper(),'unsupported XML declaration')
    root=ET.fromstring(raw)
    need(root.tag=='osm' and root.find('remark') is None,'not complete OSM XML')
    def index(kind):
        records=root.findall(kind)
        found={int(r.attrib['id']):r for r in records}
        need(len(found)==len(records),'duplicate '+kind)
        return found
    nodes=index('node')
    ways=index('way')
    relations=index('relation')
    def tags(el):
        return {c.attrib['k']:c.attrib['v'] for c in el.findall('tag')}
    coords={}
    for k,r in nodes.items():
        x,y=[Decimal(r.attrib[t]) for t in ('lon','lat')]
        need(-180<=x<=180 and -90<=y<=90,'invalid WGS84')
        coords[k]=x,y
    if bbox:
        w,s,e,n=map(Decimal,bbox)
        need(-180<=w<e<=180 and -90<=s<n<=90,'invalid bbox')
    pairs={}; skip={}; skipped_ways=[]
    for k,r in sorted(ways.items()):
        t=tags(r)
        if t.get('highway') not in ROADS or t.get('area')=='yes':
            skipped_ways.append(k)
            continue
        refs=[int(nd.attrib['ref']) for nd in r.findall('nd')]
        need(len(refs)>=2 and set(refs)<=coords.keys(),'missing node geometry: '+str(k))
        for i,(a,b) in enumerate(zip(refs,refs[1:])):
            if bbox and not all(w<=x<=e and s<=y<=n for x,y in (coords[a],coords[b])):
                skip[k,i]='outside_bbox'
            elif a==b:
                skip[k,i]='self_loop'
            else: pairs[k,i]=tuple(sorted((a,b)))
    # Quarantine the whole ambiguity, never merge points or invent a connection.
    xy={k:tuple(round(v*100000) for v in coords[k]) for k in {v for p in pairs.values() for v in p}}
    count=Counter(xy.values()); multiplicity=Counter(pairs.values())
    degree=Counter(v for p in pairs.values() for v in p)
    for key,p in list(pairs.items()):
        if multiplicity[p]>1: reason='parallel'
        elif lab_coincident_s0 and xy[p[0]]==xy[p[1]]: reason='zero_quantized_length'
        elif not lab_coincident_s0 and any(count[xy[u]]>1 for u in p): reason='ambiguous_quantization'
        elif any(degree[u]>(7 if lab_long_s4 else 4) for u in p): reason='degree_above_7' if lab_long_s4 else 'degree_above_4'
        else: continue
        skip[key]=reason
        del pairs[key]
    need(pairs,'no unambiguous supported road geometry')
    xy={v:xy[v] for v in sorted({v for p in pairs.values() for v in p})}
    rel=[dict(id=k,members=[dict(m.attrib) for m in r.findall('member')],tags=tags(r)) for k,r in sorted(relations.items()) if tags(r).get('type','').startswith('restriction') or any(t.split(':')[0]=='restriction' for t in tags(r))]
    # Each record identifies a geometric incidence only; orientation is NOT a travel direction.
    graph=dict(schema='ncdr224-osm-readonly-v1',source_sha256=sha(raw),attribution='© OpenStreetMap contributors · ODbL 1.0',
      nodes=[dict(id=k,quantized_xy=v) for k,v in xy.items()],
      arcs=[{'way':k,'segment':f'{k}:{i}','from':a,'to':b,'direction':'geometry_only','access_status':'UNKNOWN_ACCESS'} for (k,i),(a,b) in pairs.items()],
      restriction_records=rel,restriction_relations=[r['id'] for r in rel],excluded_ways=skipped_ways,
      excluded_segments=[[k,i,reason] for (k,i),reason in sorted(skip.items())])
    adj=defaultdict(set)
    for a,b in pairs.values(): adj[a].add(b);adj[b].add(a)
    components=[]
    while adj:
        q=[next(iter(adj))]; size=0
        while q:
            u=q.pop()
            if u in adj: q.extend(adj.pop(u)); size+=1
        components.append(size)
    metadata=dict(attribution=graph['attribution'],source_sha256=sha(raw),bbox=bbox,source_way_count=len(ways),
      selected_way_count=len({k for k,i in pairs}),selected_segment_count=len(pairs),selected_node_count=len(xy),
      unsupported_or_nonroad_way_ids=skipped_ways,excluded_segments=graph['excluded_segments'],exclusions=dict(Counter(skip.values())),
      unencoded_restriction_ids=graph['restriction_relations'],component_sizes=sorted(components,reverse=True),
      retained_way_segment_node_ids=[[k,i,a,b] for (k,i),(a,b) in pairs.items()])
    return xy,pairs,graph,metadata

def run(base,raw,bbox=None,verify_file=None,budget=2500,*,lab_long_s4=False,lab_coincident_s0=False):
    need(not lab_coincident_s0 or lab_long_s4,'coincident keys require long S4 profile')
    xy,pairs,graph,summary=derive(raw,bbox,lab_long_s4=lab_long_s4,lab_coincident_s0=lab_coincident_s0)
    need(256<=budget<=65535,'projected budget out of bounds')
    while True:
        try: parcels=plan(graph,strategy='min-cut',max_raw=budget,lab_long_s4=lab_long_s4,lab_coincident_s0=lab_coincident_s0)['parcels']
        except ValueError as exc:
            if 'permits at most' not in str(exc) or budget==65535: raise
            budget=min(65535,budget*2); continue
        if len(parcels)<=128: break
        need(budget<65535,'independent decoder limit 128')
        budget=min(65535,budget*2)
    owners={r['id']:'lab-'+str(p['key'][0]) for p in parcels for r in p['nodes']}
    need(set(owners)==set(xy),'source partition mismatch')
    if verify_file is None: blob,_=container(link(xy,list(pairs.values()),owners,lab_long_s4=lab_long_s4,lab_coincident_s0=lab_coincident_s0))
    else: blob=verify_file.read_bytes()
    need(blob[13:86]==b"NO_GO"+bytes(68),"wrong laboratory header")
    result=readback(blob,xy,pairs,owners,lab_long_s4=lab_long_s4,lab_coincident_s0=lab_coincident_s0)
    result.pop('name')
    if lab_coincident_s0:
        result['independent_readback']='SEPARATE_PHYSICAL_HEAD_KEYS_S0_S2_S4_S5_READER'
    return blob,dict(profile='LAB_COINCIDENT_KEYS_GEOMETRY_ONLY' if lab_coincident_s0 else 'LAB_LONG_S4_GEOMETRY_ONLY' if lab_long_s4 else 'LAB_GEOMETRY_ONLY',source=summary,artifact=result,partition_projected_budget=budget,
        source_graph_sha256=sha(canon(graph)),release='NO_GO',drivable=False,native_execution=False,addresses_encoded=False,
        limitations='Undirected incidence only; no direction, access, turn, real length, native identity, search, or route support. Header uses laboratory scaffold.')
