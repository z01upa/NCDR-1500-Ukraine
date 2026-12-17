"""Extend the frozen Kharkiv source with whole civil ways at the reviewed OSM settlement."""
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET
from collections import Counter

import osmium
from shapely.geometry import shape,LineString,Point
from shapely.prepared import prep
from pisochyn_boundary import ID,VERSION,IDENTITY,PIN,BOUNDARY_PIN

NATIONAL='82c23adb881ae522359af9fc11a2b95077ab089dd1d156ee38bb9bf0833e8dad'
BASE='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
ROADS=set('motorway trunk primary secondary tertiary unclassified residential living_street service track road motorway_link trunk_link primary_link secondary_link tertiary_link'.split())
CLASSES={'amenity':{'hospital','fuel','parking','library'},'tourism':{'museum'}}
def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()
def civic(obj):
    t=obj.tags
    return (not any(t.get(k) for k in ('military','defence','security','surveillance'))
            and t.get('landuse')!='military'
            and t.get('amenity') not in ('police','prison','courthouse','fire_station'))
def poi(obj):
    return any(obj.tags.get(k) in v for k,v in CLASSES.items())
def signature(node):
    tag=node.tag
    common=(node.attrib.get('version'),sorted((t.get('k'),t.get('v')) for t in node.findall('tag')))
    if tag=='node':
        return common,tuple(round(float(node.get(k))*1e7) for k in ('lon','lat'))
    if tag=='way':
        return common,tuple(n.get('ref') for n in node.findall('nd'))
    return common,tuple((m.get('type'),m.get('ref'),m.get('role')) for m in node.findall('member'))
def stream(path):
    events=iter(ET.iterparse(path,events=('start','end')))
    _,root=next(events)
    if root.tag!='osm':
        raise ValueError('not OSM XML')
    for event,node in events:
        if event=='end' and node.tag in ('node','way','relation'):
            yield node
            root.remove(node)
def run(national,base,piso,out):
    actual={'national':digest(national),'base':digest(base)}
    if actual!={'national':NATIONAL,'base':BASE}:
        raise ValueError('wrong source revision')
    f=json.loads(piso.read_bytes())['features'][0]
    if f['properties']!=dict(scope='settlement',settlement_name='Пісочин',source_id=IDENTITY,geometry_sha256=PIN):
        raise ValueError('wrong settlement identity')
    # Check the polygon content, not just a copied provenance label.
    # osmosis-generated geometry serialization is normalized by the extraction command.
    if digest(piso)!=BOUNDARY_PIN:
        raise ValueError('wrong independently pinned polygon bytes')
    poly=shape(f['geometry'])
    if not poly.is_valid or poly.area<=0:
        raise ValueError('invalid polygon')
    test=prep(poly)
    lo,bot,hi,top=poly.bounds
    ids=set()
    counts=Counter()
    class Select(osmium.SimpleHandler):
        def node(self,n):
            x,y=n.location.lon,n.location.lat
            if lo<=x<=hi and bot<=y<=top and civic(n) and (poi(n) or n.tags.get('addr:housenumber')) and test.covers(Point(x,y)):
                counts['address_nodes']+=bool(n.tags.get('addr:housenumber'))
                counts['poi_nodes']+=poi(n)
                writer.add_node(n)
        def way(self,w):
            h=w.tags.get('highway')
            address=bool(w.tags.get('addr:housenumber'))
            if not (h in ROADS or address or poi(w)) or not civic(w):
                return
            if any(not n.location.valid() for n in w.nodes):
                # Missing geometry cannot be used even for an inclusion test.
                counts['national_way_candidates_with_missing_coords']+=1
                return
            xy=[(n.lon,n.lat) for n in w.nodes]
            if len(xy)<2:
                return
            xs,ys=zip(*xy,strict=True)
            if max(xs)<lo or min(xs)>hi or max(ys)<bot or min(ys)>top or not test.intersects(LineString(xy)):
                return
            writer.add_way(w)
            if h in ROADS:
                ids.add(w.id)
            counts['address_ways']+=address
            counts['poi_ways']+=poi(w)
        def relation(self,r):
            if r.id==ID:
                if r.version!=VERSION:raise ValueError('national Pisochyn boundary version differs')
                counts['settlement_relation_seen']+=1
                writer.add_relation(r)
            if (r.tags.get('type')=='restriction' or any(t.k.startswith('restriction:') or t.k=='restriction' for t in r.tags)) and any(m.type=='w' and m.ref in ids for m in r.members):
                writer.add_relation(r)
                counts['restriction_relations']+=1
    with TemporaryDirectory() as tmp:
        additions=Path(tmp)/'additions.osm'
        with osmium.BackReferenceWriter(additions,ref_src=national,overwrite=False,remove_tags=False,relation_depth=4) as writer:
            Select().apply_file(str(national),locations=True,idx='flex_mem')
        if counts['settlement_relation_seen']!=1 or not ids:
            raise ValueError('incomplete settlement source')
        fresh={(e.tag,e.get('id')):signature(e) for e in stream(additions)}
        duplicates=set()
        for e in stream(base):
            key=e.tag,e.get('id')
            if key in fresh:
                if signature(e)!=fresh[key]:
                    raise ValueError(f'overlap changes an existing occurrence: {key}')
                duplicates.add(key)
        with out.open('xb') as f:
            f.write(b'<?xml version="1.0" encoding="UTF-8"?>\n<osm version="0.6" generator="omega-detached-union">\n')
            for source in (base,additions):
                for e in stream(source):
                    key=e.tag,e.get('id')
                    if source==additions and key in duplicates:
                        continue
                    for k in ('user','uid','changeset'):
                        e.attrib.pop(k,None)
                    e.tail=None
                    f.write(ET.tostring(e,encoding='utf-8')+b'\n')
            f.write(b'</osm>\n')
    return {'release':'NO_GO','scope':'LAB_CIVIL_SOURCE_UNION_NOT_COVERAGE_OR_ROUTING',
            'source_sha256':digest(out),'pins':actual,'pisochyn_boundary_sha256':digest(piso),
            'pisochyn_intersecting_highway_ways':len(ids),'overlaps_exact':len(duplicates),
            'added_objects':dict(Counter(k for k,i in fresh.keys()-duplicates)),'pisochyn_source_counts':dict(counts)}

if __name__=='__main__':
    print(json.dumps(run(*map(Path,sys.argv[1:5])),sort_keys=True,indent=2))
