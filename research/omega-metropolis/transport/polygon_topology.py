"""Aggregate undirected topology inside a hash-pinned WGS84 polygon."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET
from shapely.geometry import shape, LineString
from shapely.ops import unary_union
from shapely.prepared import prep
from osm_lab import derive
from component_audit import audit

def run(source, boundary, bbox, source_sha, boundary_sha):
    raw, gb = source.read_bytes(), boundary.read_bytes()
    if (hashlib.sha256(raw).hexdigest(), hashlib.sha256(gb).hexdigest()) != (source_sha,boundary_sha):
        raise ValueError('unrecognized source or boundary revision')
    g=json.loads(gb)
    if g['type']=='FeatureCollection':
        geom=unary_union([shape(f['geometry']) for f in g['features']])
    elif g['type']=='Feature':
        geom=shape(g['geometry'])
    else:
        geom=shape(g)
    if not geom.is_valid or geom.geom_type not in ('Polygon','MultiPolygon'):
        raise ValueError('invalid polygon')
    poly=prep(geom)
    _,after,_,m=derive(raw,bbox)
    skips={(w,i):why for w,i,why in m['excluded_segments'] if why not in {'outside_bbox','self_loop'}}
    want={w for w,i in skips}
    before=dict(after)
    d={}
    root=None
    import io
    for event, e in ET.iterparse(io.BytesIO(raw),events=('start','end')):
        if root is None: root=e
        if event!='end':continue
        if e.tag=='node':
            d[int(e.get('id'))]=(float(e.get('lon')),float(e.get('lat')))
        if e.tag=='way' and (w:=int(e.get('id'))) in want:
            r=[int(n.get('ref')) for n in e.findall('nd')]
            for i,(x,y) in enumerate(zip(r,r[1:])):
                if (w,i) in skips: before[w,i]=(x,y)
        if e.tag in ('node','way','relation'):root.remove(e)
    if len(before)!=len(after)+len(skips):
        raise ValueError('incomplete pre-filter topology')
    keep={}
    states=Counter()
    for k,(a,b) in before.items():
        seg=LineString([d[a],d[b]])
        if poly.covers(seg):
            keep[k]=(a,b)
            states['contained']+=1
        elif poly.intersects(seg):
            states['touch_only' if geom.touches(seg) else 'crossing_not_contained']+=1
        else:
            states['disjoint']+=1
    result=audit(keep,{k:ab for k,ab in after.items() if k in keep},0)
    result.update(scope='WGS84 source segment covered by exact polygon; no clipping',
        source_sha256=m['source_sha256'],boundary_sha256=boundary_sha,
        polygon_fates=states,excluded=Counter(v for k,v in skips.items() if k in keep))
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path)
    p.add_argument('boundary',type=Path)
    p.add_argument('--source-sha',required=True)
    p.add_argument('--boundary-sha',required=True)
    p.add_argument('--bbox',nargs=4,required=True)
    a=p.parse_args()
    print(json.dumps(run(a.source,a.boundary,a.bbox,a.source_sha,a.boundary_sha),indent=2,sort_keys=True))
