"""Export the distinct MP0/FEA road stage. Do not join any old address or POI resource."""
import argparse
import json
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from offline_city import compare,digest,verify,MARKER
from territory_view import omission_markers,PINS,PISO_BOUNDARY
from inner_audit import audit
from level_frame import validate

def export(a):
    raw=a.mp0.read_bytes(); fea=a.fea.read_bytes(); xml=a.source.read_bytes()
    r=json.loads(a.receipt.read_bytes()); receipt_hash=digest(a.review.read_bytes()); q=json.loads(a.review.read_bytes())
    ownership=json.loads(a.ownership.read_bytes())
    if (receipt_hash!=a.review_sha256 or r['release']!='NO_GO' or r['drivable'] is not False
            or q['native_accepted'] is not False or digest(fea)!=q['fea_sha256']
            or digest(raw)!=q['mp0_sha256'] or digest(raw)!=r['artifact']['sha256']
            or digest(xml)!=q['source_sha256'] or digest(xml)!=r['source']['source_sha256']
            or digest(xml)!=ownership['source_sha256']):
        raise ValueError('input revisions do not match independently pinned road stage')
    boundaries=a.kharkiv.read_bytes(),a.pisochyn.read_bytes()
    if tuple(map(digest,boundaries))!=(PINS['boundary'],PISO_BOUNDARY):
        raise ValueError('unexpected settlement boundaries')
    kh,piso=(json.loads(x)['features'][0]['geometry'] for x in boundaries)
    def rings(polygons):
        return [[[x*100000,y*100000] for x,y in ring] for poly in polygons for ring in poly]
    graph=verify(raw,lab_long_s4=True,lab_coincident_s0=True)
    mp=[[x for point in e for x in point] for e in graph['logical_edges']]
    levels=[]
    for layer in audit(fea,geometry=True):
        lines=[]
        for _,features in layer['geometry']:
            for kind,_,_,_,_,label,points in features:
                if label or kind not in range(20,27):
                    raise ValueError('unsupported graphic view feature')
                lines.append([x for point in points for x in point])
        levels.append(lines)
    if list(map(len,levels))!=q['level_records'] or len(mp)!=ownership['logical_edges']:
        raise ValueError('incomplete geometric inventory')
    diff=[compare(mp,l) for l in levels]
    if diff[0]['mpOnly'] or diff[0]['feaOnly']:
        raise ValueError('new detailed FEA differs from MP0')
    count=len(r['source']['excluded_segments'])
    marks=omission_markers(xml,r,count)
    data={'schema':'omega-offline-city-preview-2','sha256':digest(fea),'mp':mp,'levels':levels,
          'city':'KHARKIV + PISOCHYN · лабораторна геометрія','counts':list(map(len,levels)),
          'scale_keys':validate(fea),'streets':[],'pois':[],'comparison':diff,
          'territory':{'city':'KHARKIV','geometry_only':True,
                       'piso_boundary':rings(piso['coordinates']),'boundary':rings([kh['coordinates']]),
                       'streets':[],'omitted':marks,
                       'counts':{'retained_inside':ownership['classes'],'named_edges':0,'omitted':count}}}
    template=(HERE/'offline_view.template.html').read_text(encoding='utf-8')
    if template.count(MARKER)!=1 or a.output.suffix.lower()!='.html':
        raise ValueError('expected detached HTML output')
    with a.output.open('x',encoding='utf-8',newline='\n') as f:
        f.write(template.replace(MARKER,json.dumps(data,separators=(',',':')).replace('<','\\u003c')))
    return {'scope':'GEOMETRY_STAGE_ONLY_NO_ADDRESS_OR_POI_REUSE','release':'NO_GO','L0_match':diff[0]['shared'],
            'FEA_levels':data['counts'],'source_sha256':q['source_sha256'],'mp0_sha256':digest(raw),
            'fea_sha256':digest(fea),'omission_markers':count}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('source','mp0','receipt','fea','review','ownership','kharkiv','pisochyn','output'):
        p.add_argument(k,type=Path)
    p.add_argument('--review-sha256',required=True)
    try:
        print(json.dumps(export(p.parse_args()),sort_keys=True,indent=2))
    except (KeyError,ValueError,OSError) as e:
        p.exit(2,f'NO_GO: {e}\n')
