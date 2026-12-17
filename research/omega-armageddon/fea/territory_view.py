"""Render only the admitted Kharkiv revision with reviewed Ukrainian labels and omissions."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import sys
from xml.etree import ElementTree as ET

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent)]
from offline_city import export,digest
from address_source.city_rd import plan,verify
from address_factory.city_cty import BOUNDARY
PISO_BOUNDARY='3b30b87c9a9cf9907bd459d6ca1033a5e4f64c8065cfcdec8ddbec533d09023e'

PINS={
    'source':'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52',
    'index':'4f97314f3a98054b390383d7376f221aa1536fb13f62bd27073fe06a50bdb344',
    'crosswalk':'eef180b251405c36953c09eda139b93f07e1cecfbef6a63ad40b58e4da3646f1',
    'boundary':BOUNDARY,
    'receipt':'31d327718c14c502179082fce7efb117602bd8dc0cc022490484b7230bb10903',
}

def omission_markers(source,receipt,expected=61):
    wanted={}
    for way,ordinal,reason in receipt['source']['excluded_segments']:
        if reason!='zero_quantized_length' or ordinal in wanted.setdefault(way,set()):
            raise ValueError('unexpected omission ledger')
        wanted[way].add(ordinal)
    if sum(map(len,wanted.values()))!=expected:
        raise ValueError('unexpected omission count')
    refs={}
    def scan(kind,consume):
        events=iter(ET.iterparse(BytesIO(source),events=('start','end')))
        _,root=next(events)
        if root.tag!='osm':
            raise ValueError('unexpected XML root')
        for e,node in events:
            if e=='end' and node.tag in ('node','way','relation'):
                if node.tag==kind:
                    consume(int(node.attrib['id']),node)
                root.remove(node)
    def way(i,node):
        if i in wanted:
            ids=[int(z.attrib['ref']) for z in node.findall('nd')]
            for j in wanted[i]:
                a,b=ids[j:j+2]
                refs[i,j]=(a,b)
    scan('way',way)
    nodes={}
    keys={n for pair in refs.values() for n in pair}
    def point(i,node):
        if i in keys:
            nodes[i]=tuple(float(node.attrib[k])*100000 for k in ('lon','lat'))
    scan('node',point)
    if len(refs)!=expected or set(nodes)!=keys:
        raise ValueError('omission geometry incomplete')
    return [[*( (x+y)/2 for x,y in zip(nodes[a],nodes[b],strict=True) ), nodes[a]==nodes[b]]
            for _,(a,b) in sorted(refs.items())]

def enrich_view(paths, raw, streets, payload, piso=None, ownership=None):
    local={k:p.read_bytes() for k,p in paths.items()}
    if {k:digest(b) for k,b in local.items()}!=PINS:
        raise ValueError('wrong reviewed private inputs; do not reconstruct names by proximity')
    pins={k:PINS[k] for k in ('source','index','crosswalk')}
    pins.update(mp0=digest(raw['mp0']),cty=digest(raw['cty']))
    detail=[None]*len(streets)
    def collect(i,label,edge):
        if detail[i] is None:
            detail[i]=[label,[]]
        if detail[i][0]!=label:
            raise ValueError('unexpected mixed name identity')
        detail[i][1].append([v for point in edge for v in point])
    rows,count,physical=plan(local['source'],raw['mp0'],raw['cty'],local['index'],
                             local['crosswalk'],pins,on_geometry=collect)
    verify(raw['rd'],raw['cty'],rows)
    if (count,physical)!=(39241,39958) or None in detail:
        raise ValueError('incomplete reviewed street memberships')
    geo=json.loads(local['boundary'])['features'][0]['geometry']
    if geo['type']!='Polygon':
        raise ValueError('unexpected Kharkiv boundary')
    boundary=[[[x*100000,y*100000] for x,y in ring] for ring in geo['coordinates']]
    omitted=omission_markers(local['source'],json.loads(local['receipt']))
    if sum(x[2] for x in omitted)!=1:
        raise ValueError('unexpected truly degenerate count')
    payload['territory']={'city':'KHARKIV','boundary':boundary,'streets':detail,'omitted':omitted,
                          'pisochyn':'BLOCKED_NO_REVIEWED_SETTLEMENT_BOUNDARY',
                          'counts':{'named_edges':count,'omitted':len(omitted)}}
    if piso:
        if digest(piso)!=PISO_BOUNDARY:
            raise ValueError('unexpected Pisochyn polygon')
        f=json.loads(piso)['features'][0]
        if f['properties']['source_id']!='osm:relation/3559942@35':
            raise ValueError('unexpected Pisochyn settlement')
        payload['territory']['piso_boundary']=[[[x*100000,y*100000] for x,y in ring]
                                             for polygon in f['geometry']['coordinates'] for ring in polygon]
        payload['territory']['pisochyn']='BOUNDARY_ONLY_NO_COMPILED_CITY_INDEX'
    if ownership:
        if not piso or digest(ownership)!='b35d98c2f6223ff0449ad484b5ac77aee9e510961ba3a9e13f97f6334ef3a818':
            raise ValueError('unreviewed ownership census')
        report=json.loads(ownership)
        payload['territory']['counts'].update(retained_inside=report['classes'])
    return {'territory_scope':'KHARKIV_PLUS_EXISTING_CONTEXT_ONLY',
            'pisochyn_accepted':False,'pisochyn_boundary_sha256':PISO_BOUNDARY if piso else None,'street_occurrences':count,'physical_street_copies':physical,
            'omission_markers':len(omitted),'boundary_sha256':PINS['boundary']}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('zip','output','source','index','crosswalk','boundary','receipt'):
        p.add_argument(key,type=Path)
    p.add_argument('--piso-boundary',type=Path)
    p.add_argument('--ownership',type=Path)
    a=p.parse_args()
    try:
        paths={k:getattr(a,k) for k in PINS}
        result=export(a.zip,a.output,enrich=lambda r,s,d:enrich_view(paths,r,s,d,a.piso_boundary.read_bytes() if a.piso_boundary else None,
                      a.ownership.read_bytes() if a.ownership else None))
        print(json.dumps(result,sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError) as e:
        p.exit(2,f'NO_GO: {e}\n')
