"""Audit exact unrounded OSM segment geometry against a pinned municipal polygon."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import xml.etree.ElementTree as ET
from shapely.geometry import LineString, shape
from shapely.prepared import prep

ROAD_CLASSES = frozenset('motorway trunk primary secondary tertiary residential living_street unclassified service road motorway_link trunk_link primary_link secondary_link tertiary_link'.split())

def count(source, polygon_data):
    features=json.loads(polygon_data)['features']
    if len(features)!=1:
        raise ValueError('single municipal feature required')
    obj=features[0]
    poly=shape(obj['geometry'])
    if not poly.is_valid or poly.is_empty or not poly.area:
        raise ValueError('invalid municipal polygon')
    pre=prep(poly)
    if b'<!DOCTYPE' in source.upper() or b'<!ENTITY' in source.upper():
        raise ValueError('unsupported XML declaration')
    r=ET.fromstring(source)
    if r.tag!='osm' or r.find('remark') is not None:
        raise ValueError('incomplete source')
    nodes={}; byclass=defaultdict(Counter); seen=set()
    for el in r.findall('node'):
        i=int(el.get('id'))
        if i in nodes: raise ValueError('duplicate source node')
        nodes[i]=(float(el.get('lon')),float(el.get('lat')))
    for way in r.findall('way'):
        i=int(way.get('id'))
        if i in seen: raise ValueError('duplicate source way')
        seen.add(i)
        tags={t.get('k'):t.get('v') for t in way.findall('tag')}
        h=tags.get('highway')
        if h not in ROAD_CLASSES or tags.get('area')=='yes': continue
        if any(k in tags for k in ('military','defence','security','surveillance')) or tags.get('landuse')=='military':continue
        refs=[int(n.get('ref')) for n in way.findall('nd')]
        if len(refs)<2: raise ValueError('short source way')
        counter=byclass[h]
        for a,b in zip(refs,refs[1:]):
            x,y=nodes[a],nodes[b]
            if x==y: kind='degenerate_source_xy'
            else:
                line=LineString((x,y))
                if pre.covers(line):kind='contained_or_on_boundary'
                elif not pre.intersects(line):kind='outside_dependency'
                elif poly.intersection(line).length>0:kind='crossing_with_inside_part'
                else:kind='boundary_touch_only'
            counter[kind]+=1
    totals=Counter()
    for v in byclass.values():totals.update(v)
    if not totals:raise ValueError('no supported road segments')
    return dict(scope='POLYGON_SEGMENT_AUDIT_NOT_A_CLIP_OR_RELEASE',source_sha256=sha256(source).hexdigest(),
                boundary_sha256=sha256(polygon_data).hexdigest(),boundary=obj['properties'],
                totals=totals,by_class=byclass,geometry_changed=False,native_encoding=False,release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path)
    p.add_argument('boundary',type=Path)
    a=p.parse_args()
    print(json.dumps(count(a.source.read_bytes(),a.boundary.read_bytes()),sort_keys=True,indent=2))
