"""Geometry-first historical NWB screen; does not interpret or emit S8."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from math import ceil, dist, isfinite
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from aalbeke_geometry import project_shapes,stock_shapes,separation

STREETS={
    'Oude Delft':(503,{357959:b'OUDE DELFT'}),
    'Bagijnhof':(503,{357935:b'BAGIJN'}),
    'Oudegracht':(344,{392295:b'OUDE'}),
}

def points(line):
    for a,b in zip(line,line[1:]):
        n=max(1,ceil(dist(a,b)/2))
        for j in range(n):
            t=j/n
            yield tuple(x+(y-x)*t for x,y in zip(a,b))
    yield line[-1]

def orientations(a,b,limit):
    forward=max(dist(a[0],b[0]),dist(a[-1],b[-1]))
    reverse=max(dist(a[0],b[-1]),dist(a[-1],b[0]))
    if min(forward,reverse)>limit:
        return ()
    if any(separation(p,y)>limit for x,y in ((a,b),(b,a)) for p in points(x)):
        return ()
    return tuple(sign for sign,d in ((1,forward),(-1,reverse)) if d<=limit)

def screen(nwb,stock,limit,control_ids=None,parity_rows=None):
    pairs=[(i,j,s) for i,a in enumerate(nwb) for j,b in enumerate(stock)
           for s in orientations(a,b,limit)]
    left=Counter(i for i,_,_ in pairs)
    right=Counter(j for _,j,_ in pairs)
    unique=[(i,j,s) for i,j,s in pairs if left[i]==right[j]==1]
    diagnostics={} if control_ids is None else {str(public_id):next((s for a,_,s in unique if a==i),None)
                                                   for i,public_id in control_ids.items()}
    oriented=Counter('/'.join(parity_rows[i][::s]) for i,_,s in unique) if parity_rows is not None else {}
    return dict(oriented_public_parity=dict(oriented),control_orientation=diagnostics,orientation_candidates=len(pairs),unique=len(unique),
                forward=sum(s==1 for _,_,s in unique),reverse=sum(s==-1 for _,_,s in unique),
                unmatched_nwb=len(nwb)-len(left),ambiguous_nwb=len(left)-len(unique))

def load_street(path,municipality,street):
    raw=path.read_bytes()
    doc=json.loads(raw)
    if ('error' in doc or doc.get('exceededTransferLimit')
            or doc.get('spatialReference',{}).get('wkid')!=28992):
        raise ValueError('incomplete NWB response or wrong projection')
    scoped=[row for row in doc['features'] if row['attributes']['gme_id']==municipality
            and row['attributes']['stt_naam']==street]
    if not scoped or len({r['attributes']['objectid'] for r in scoped})!=len(scoped):
        raise ValueError('empty or duplicate scoped records')
    if any(len(r['geometry']['paths'])!=1 or len(r['geometry']['paths'][0])<2
           or any(len(p)!=2 or not all(map(isfinite,p)) for p in r['geometry']['paths'][0])
           for r in scoped):
        raise ValueError('unsupported geometry')
    return sha256(raw).hexdigest(),sorted(scoped,key=lambda r:r['attributes']['objectid'])

def compare(mp,rd,directory):
    stock=stock_shapes(mp,rd,{i:n for _,owners in STREETS.values() for i,n in owners.items()})
    result={}
    for street,(municipality,owners) in STREETS.items():
        pin,rows=load_street(directory/(street+'.json'),municipality,street)
        lines=[r['geometry']['paths'][0] for r in rows]
        curves={slot:line for i in owners for slot,line,_ in stock[i]}
        projected=project_shapes(curves.values(),target=b'EPSG:28992',origin=(0,0))
        length_diff=[abs(sum(dist(a,b) for a,b in zip(line,line[1:]))-r['attributes']['st_length(shape)'])
                     for line,r in zip(lines,rows,strict=True)]
        parity_rows=[tuple(r['attributes']['hnrstr'+s].strip() or '?' for s in ('lnks','rhts'))
                     for r in rows]
        parity=Counter(map('/'.join,parity_rows))
        result[street]=dict(nwb_response_sha256=pin,nwb_rows=len(rows),stock_s8_curves=len(curves),
                            parity_pairs=dict(parity),max_geometry_length_difference_m=max(length_diff),
                            geometry_screen={str(m):screen(lines,projected,m,{i:int(r['attributes']['wvk_id']) for i,r in enumerate(rows)
                                             if r['attributes']['wvk_id'] in {168295168,168295170,167295112}},parity_rows)
                                             for m in (5,10)})
    return dict(scope='HISTORICAL_GEOMETRY_CANDIDATES_ONLY',native_s8_evidence=False,release='NO_GO',streets=result)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('mp0','rd','nwb_responses'):
        p.add_argument(name,type=Path)
    a=p.parse_args()
    print(json.dumps(compare(a.mp0,a.rd,a.nwb_responses),sort_keys=True,indent=2))
