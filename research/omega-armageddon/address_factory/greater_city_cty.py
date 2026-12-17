"""Detached logical two-settlement labels; no automatic boundary admission or native format claim."""
import argparse
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
from struct import pack_into
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from city_cty import BOUNDARY,verify_city_record

NAMES=('KHARKIV','PISOCHYN')

def digest(value):
    return sha256(value).hexdigest()

def validate_feature(feature):
    if feature.get('type')!='Feature':
        raise ValueError('expected a reviewed boundary feature')
    geo=feature['geometry']
    coords=geo['coordinates']
    polygons=[coords] if geo['type']=='Polygon' else coords if geo['type']=='MultiPolygon' else []
    if not polygons:
        raise ValueError('a settlement point or rectangle metadata is not a polygon')
    for polygon in polygons:
        if not polygon:
            raise ValueError('empty polygon')
        for ring in polygon:
            if (len(ring)<4 or ring[0]!=ring[-1] or any(
                    len(p)!=2 or not all(type(v) in (float,int) and isfinite(v) for v in p)
                    or not (-180<=p[0]<=180 and -90<=p[1]<=90) for p in ring)):
                raise ValueError('invalid closed coordinate ring')
            if abs(sum(a[0]*b[1]-b[0]*a[1] for a,b in zip(ring,ring[1:])))<=1e-12:
                raise ValueError('degenerate coordinate ring')

def compile_labels(khk, boundaries, plan):
    verify_city_record(khk)
    if tuple(boundaries)!=NAMES or set(plan)!=set(NAMES):
        raise ValueError('two separately reviewed settlement polygons required')
    actual={k:digest(b) for k,b in boundaries.items()}
    if len(set(actual.values()))!=2 or actual['KHARKIV']!=BOUNDARY:
        raise ValueError('duplicate boundaries or different Kharkiv baseline')
    identities=set()
    for name in NAMES:
        claim=plan[name]
        if (set(claim)!={'sha256','scope','source_id'}
                or claim['sha256']!=actual[name] or claim['scope']!='settlement'
                or type(claim['source_id']) is not str or not claim['source_id'].strip()
                or claim['source_id'] in identities):
            raise ValueError('wrong independent settlement identity or pin')
        identities.add(claim['source_id'])
        doc=json.loads(boundaries[name])
        if doc.get('type')!='FeatureCollection' or len(doc['features'])!=1:
            raise ValueError('expected exactly one reviewed feature per settlement')
        f=doc['features'][0]
        validate_feature(f)
        if name=='PISOCHYN':
            props=f['properties']
            if (props.get('settlement_name')!='Пісочин' or props.get('scope')!='settlement'
                    or props.get('source_id')!=claim['source_id']):
                raise ValueError('not a separately bound settlement identity')
    head=bytearray(khk[:94])
    pack_into('<HII',head,84,3,2,450)
    record=bytearray(178)
    record[34:42]=b'PISOCHYN'
    out=bytes(head)+khk[94:]+bytes(record)
    if len(out)!=450 or out[94:272]!=khk[94:]:
        raise ValueError('baseline identity changed')
    return out,{'ordinals':dict(zip(NAMES,range(2))), 'boundary_sha256':actual,
                'cty_sha256':digest(out),'scope':'LOGICAL_LABELS_ONLY',
                'native_accepted':False,'release':'NO_GO'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cty','kharkiv','pisochyn','review','output'):
        p.add_argument(name,type=Path)
    p.add_argument('--review-sha256',required=True)
    a=p.parse_args()
    try:
        review=a.review.read_bytes()
        if digest(review)!=a.review_sha256 or not a.output.name.endswith('.NON_DRIVABLE.ctylogical'):
            raise ValueError('expected a separately pinned review plan and detached logical output')
        data,result=compile_labels(a.cty.read_bytes(),{'KHARKIV':a.kharkiv.read_bytes(),
                          'PISOCHYN':a.pisochyn.read_bytes()},json.loads(review))
        with a.output.open('xb') as f:
            f.write(data)
        print(json.dumps(result,sort_keys=True))
    except (OSError,ValueError,KeyError,TypeError) as e:
        p.exit(2,f'NO_GO: {e}\n')
