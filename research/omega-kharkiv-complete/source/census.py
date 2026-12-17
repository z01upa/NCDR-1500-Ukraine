"""Survey OSM XML objects; outputs aggregate, reproducible source-only counts."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import xml.etree.ElementTree as ET

def scan(source):
    objects, addr, poi, restriction_types = (Counter() for _ in range(4))
    nodes, ways, relids, restrictions, boundary_ids = set(), {}, set(), [], []
    object_ids = {'node': set(), 'relation': relids}
    rows = []
    root = None
    relevant_tags = {'highway','name','type','restriction','boundary','amenity','shop','tourism','leisure','office','craft','healthcare'}
    for event, e in ET.iterparse(source, events=('start','end')):
        if root is None:
            root = e
            if root.tag != 'osm':
                raise ValueError('expected OSM XML root')
        if event != 'end':
            continue
        if e.tag in ('remark','error'):
            raise ValueError('incomplete or invalid provider response')
        if e.tag not in ('node','way','relation'):
            continue
        ident = int(e.attrib['id'])
        if ident in (ways if e.tag == 'way' else object_ids[e.tag]):
            raise ValueError(f'duplicate {e.tag} id {ident}')
        objects[e.tag] += 1
        t = {x.attrib['k']:x.attrib['v'] for x in e.findall('tag')
             if x.attrib['k'] in relevant_tags or x.attrib['k'].startswith(('addr:', 'restriction:'))}
        for k in t:
            if k.startswith('addr:'):
                addr[k] += 1
        for k in t.keys() & {'amenity','shop','tourism','leisure','office','craft','healthcare'}:
            poi[k] += 1
        if e.tag == 'node':
            object_ids['node'].add(ident)
            if 'lat' in e.attrib and 'lon' in e.attrib:
                nodes.add(ident)
        elif e.tag == 'way':
            refs = [int(n.attrib['ref']) for n in e.findall('nd')]
            ways[ident] = refs
            if 'highway' in t:
                rows.append((ident, t['highway'], bool(t.get('name','').strip())))
        else:
            relids.add(ident)
            if t.get('boundary') == 'administrative':
                boundary_ids.append(ident)
            if t.get('type','').split(':')[0] == 'restriction':
                members = [(m.attrib['type'],m.attrib['role'],int(m.attrib['ref'])) for m in e.findall('member')]
                keys = tuple(sorted(k for k in t if k == 'restriction' or k.startswith('restriction:')))
                restrictions.append((members, keys))
                for k in keys:
                    restriction_types[(k,t[k] if not k.endswith(':conditional') else '<conditional expression>')] += 1
        e.clear()
        root.remove(e)
    if not objects['node'] or not rows:
        raise ValueError('no road source; cannot infer coverage')
    missing_way_geometry, missing_refs = set(), 0
    for wid, refs in ways.items():
        n = sum(i not in nodes for i in refs)
        missing_refs += n
        if n or len(refs)<2:
            missing_way_geometry.add(wid)
    class_rows = {}
    for wid, cls, named in rows:
        refs = ways[wid]
        c = class_rows.setdefault(cls,Counter())
        c['ways'] += 1
        c['named_ways' if named else 'unnamed_ways'] += 1
        c['source_segments'] += max(0,len(refs)-1)
        c['named_source_segments' if named else 'unnamed_source_segments'] += max(0,len(refs)-1)
        c['segments_missing_geometry'] += sum(a not in nodes or b not in nodes for a,b in zip(refs,refs[1:]))
        c['repeated_node_segments'] += sum(a==b for a,b in zip(refs,refs[1:]))
        c['ways_missing_geometry'] += wid in missing_way_geometry
    audit = Counter()
    for members, keys in restrictions:
        audit['relations'] += 1
        via = tuple(k for k,r,_ in members if r=='via')
        audit['via_node' if via==('node',) else 'via_way' if via and set(via)=={'way'} else 'missing_or_mixed_via'] += 1
        audit['conditional'] += any(k.endswith(':conditional') for k in keys)
        audit['relations_missing_members'] += any(
            i not in {'node':object_ids['node'],'way':ways,'relation':relids}.get(k,()) for k,_,i in members)
        audit['relations_with_incomplete_way_geometry'] += any(k=='way' and i in missing_way_geometry for k,_,i in members)
    totals = Counter()
    for c in class_rows.values():
        totals.update(c)
    return dict(objects=dict(objects), nodes_missing_coordinates=objects['node']-len(nodes),
        ways_missing_geometry=len(missing_way_geometry), missing_node_refs=missing_refs,
        highway_totals=dict(totals), highway_classes=class_rows, address_tags=addr,
        poi_tags=poi, restriction_audit=audit, restriction_tags=[[*k,v] for k,v in sorted(restriction_types.items())],
        administrative_relation_ids=sorted(boundary_ids), release='NO_GO',
        limitations='Counts of XML contents, including dependency objects; not clipped coverage, native encoding or current access.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source')
    arg=p.parse_args()
    with open(arg.source,'rb') as stream:
        sha=sha256()
        for b in iter(lambda:stream.read(2**20),b''):
            sha.update(b)
        stream.seek(0)
        out=scan(stream)
    out['source_sha256']=sha.hexdigest()
    print(json.dumps(out,sort_keys=True,indent=2))

if __name__ == '__main__':
    main()
