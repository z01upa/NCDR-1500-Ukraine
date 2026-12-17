"""Project every retained road occurrence from pinned primary OSM XML into lab FEA."""
import argparse
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import sys
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'fea'),str(ROOT/'mp0_crosswalk')]
from mp0_crosswalk import bind, verify
from factory import compile_data, source_plan, verify_plan
from revision_guard import compare


def city_plan(source, mp0, receipt):
    pinned, rows=bind(source,mp0,receipt)
    if not rows:
        raise ValueError('empty city road graph')
    nodes={int(n.attrib['id']):[round(Decimal(n.attrib[k])*100000) for k in ('lon','lat')]
           for n in ET.fromstring(source).findall('node')}
    census=verify(mp0,lab_long_s4=True,lab_coincident_s0=True)
    features=[]
    for way,i,a,b,forward,u,v,_ in rows:
        ordered=[u,v] if forward else [v,u]
        features.append(dict(type='Feature',id=f'{way}:{i}',
            geometry=dict(type='LineString',coordinates=[nodes[a],nodes[b]]),
            properties=dict(kind=20,anchor=nodes[a],masks=[1,None,None,None],
                            label='',road_heads=ordered)))
    xs,ys=zip(*(p for f in features for p in f['geometry']['coordinates']))
    x,y=min(xs),min(ys)
    pitch=512
    grid=[x,y,pitch,pitch,1+(max(xs)-x)//pitch,1+(max(ys)-y)//pitch]
    doc=dict(type='FeatureCollection',grid=grid,scales=[[1,2,3,4],[5,6,7],[8,9],[10,11,12,13]],
             mp0_sha256=pinned['mp0_sha256'],features=features)
    normalized=json.loads(json.dumps({k:census[k] for k in
                                      ('file_sha256','logical_keyed_nodes','logical_keyed_edges')}))
    guard=compare(doc,normalized,mp0)
    outside=sum((f['geometry']['coordinates'][0][0]-x)//pitch!=(f['geometry']['coordinates'][1][0]-x)//pitch or
                (f['geometry']['coordinates'][0][1]-y)//pitch!=(f['geometry']['coordinates'][1][1]-y)//pitch
                for f in features)
    return doc,dict(guard,source_sha256=pinned['source_sha256'],source_graph_sha256=receipt['source_graph_sha256'],
                    external_context='as_supplied_by_pinned_source',source_omissions=receipt['source']['exclusions'],
                    grid=grid,cross_cell_lines=outside,scope='RETAINED_ROADS_LAB_ONE_LEVEL',
                    all_geographic_roads=False,native_accepted=False,display_or_scale_policy_confirmed=False,
                    attribution=receipt['source']['attribution'])


def run(source,mp0,receipt,raw=None):
    doc,proof=city_plan(source,mp0,receipt)
    if raw is None:
        raw,counts=compile_data(doc)
    else:
        counts=verify_plan(raw,source_plan(doc))
    if counts!=[proof['keyed_road_paths'],0,0,0]:
        raise ValueError('not the complete retained-road plan')
    return raw,dict(proof,level_records=counts,fea_sha256=sha256(raw).hexdigest(),fea_bytes=len(raw))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('source','mp0','receipt','output'):
        p.add_argument(key,type=Path)
    p.add_argument('--verify',action='store_true')
    a=p.parse_args()
    if not a.output.name.endswith('.NON_DRIVABLE.fealab'):
        p.error('output must have .NON_DRIVABLE.fealab suffix')
    raw,proof=run(a.source.read_bytes(),a.mp0.read_bytes(),json.loads(a.receipt.read_bytes()),
                  a.output.read_bytes() if a.verify else None)
    if not a.verify:
        with a.output.open('xb') as f:
            f.write(raw)
    print(json.dumps(proof,sort_keys=True))
