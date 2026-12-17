"""Join a laboratory graph to its frozen OSM source; never determine current access."""
import collections
import hashlib
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

def sha(b):
    return hashlib.sha256(b).hexdigest()

def need(ok, why):
    if not ok:
        raise ValueError(why)

def derive(source, candidate):
    raw=source.read_bytes()
    base=candidate/'Map.ATLAS_LAB_ONLY/core.LAB_ONLY'
    graph=json.loads((base/'SOURCE_REPORT.json').read_bytes())
    report=json.loads((base/'REPORT.json').read_bytes())
    receipt=json.loads((candidate/'NEXUS.json').read_bytes())
    bound=json.dumps(receipt['components'],ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n'
    need(sha(bound.encode())==receipt['scope'],'scope mismatch')
    tx=json.loads((candidate/'Transaction.json').read_bytes())
    token=tx.pop('transaction')
    canonical=lambda obj:(json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n').encode()
    need(token==sha(canonical(tx))==receipt['components']['baseline'],'transaction identity mismatch')
    for name in ('SOURCE_REPORT.json','REPORT.json'):
        path=base/name
        need(sha(path.read_bytes())==tx['files'][path.relative_to(candidate).as_posix()], 'unbound transport input '+name)
    need(tx['release']==receipt['release']=='NO_GO' and receipt['native_acceptance'] is False
         and report['traffic_rules_encoded'] is False,'unexpected transport acceptance declaration')
    meta=graph['source']
    need(sha(raw)==meta['source_sha256']==report['source_sha256']==receipt['components']['source'],'source mismatch')
    mp='Address.NON_DRIVABLE_FIXTURE.mp0lab'
    mp0=sha((base/'resources'/mp).read_bytes())
    need(mp0==report['hashes'][mp]==receipt['components']['resources'][mp],'map mismatch')
    osm=ET.fromstring(raw)
    tags=lambda node:{t.attrib['k']:t.attrib['v'] for t in node.findall('tag')}
    ways={int(w.attrib['id']):([int(n.attrib['ref']) for n in w.findall('nd')],tags(w)) for w in osm.findall('way')}
    accepted=set()
    flags=collections.Counter()
    classes=collections.Counter()
    for wid,ordinal,a,b in meta['retained_way_segment_node_ids']:
        nodes,t=ways[wid]
        need(len({a,b})==2 and 0<=ordinal<len(nodes)-1 and
             {a,b}==set(nodes[ordinal:ordinal+2]) and (wid,ordinal) not in accepted,
             'unknown or duplicate source segment')
        accepted.add((wid,ordinal))
        classes[t['highway']]+=1
        if t.get('oneway') in {'yes','1','true','-1','reverse'} or t.get('junction') in {'roundabout','circular'}:
            flags['oneway_or_circular_tag']+=1
        if any(k.split(':')[0] in {'access','vehicle','motor_vehicle','motorcar'} for k in t):
            flags['explicit_access_family_tag']+=1
        if any(k.endswith(':conditional') for k in t):
            flags['conditional_tag']+=1
    need(len(accepted)==meta['selected_segment_count']==graph['artifact']['independent_logical_edges'],'segment coverage mismatch')
    retained_ways={w for w,_ in accepted}
    relevant=[r for r in osm.findall('relation') if tags(r).get('type','').split(':')[0]=='restriction' and
              any(x.attrib['type']=='way' and int(x.attrib['ref']) in retained_ways for x in r.findall('member'))]
    need(len(relevant)==len({r.attrib['id'] for r in relevant}),'duplicate relation')
    not_written=set(meta['unencoded_restriction_ids'])
    return dict(scope=receipt['scope'],mp0=mp0,source=sha(raw),retained_segments=len(accepted),
                retained_ways=len(retained_ways),class_counts=dict(classes),source_flags=dict(flags),
                restriction_relations_touching_retained_ways=len(relevant),
                touched_marked_unencoded=sum(int(r.attrib['id']) in not_written for r in relevant),
                declared_transport_encoded=report['traffic_rules_encoded'],
                limitations='Source tag indicators only; no current-access or route-safety claim.',
                release='NO_GO')

if __name__=='__main__':
    print(json.dumps(derive(*map(Path,sys.argv[1:])),sort_keys=True,indent=2))
