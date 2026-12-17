"""Fixed public lake controls of nearby stock FEA lines; never assign an area code."""
from hashlib import sha256
import json
from math import ceil, cos, hypot, radians
from pathlib import Path
from struct import unpack_from
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from fea_records import cell,records

PINS=('619beaf54396dba8fdfb96645b43336b3ad8262bb6021c393a5a215422bcb2b4',
      '2d036f53dedec578001c5c30c2959ee7d4eebc1306900fa4367c49929ec8f2d9')
NAMES=('Lake Geneva','Bodensee')


def box(points):
    x,y=zip(*points)
    return min(x),min(y),max(x),max(y)


def hitbox(a,b):
    return max(a[0],b[0])<=min(a[2],b[2]) and max(a[1],b[1])<=min(a[3],b[3])


def distance(px,py,ax,ay,bx,by):
    a,b=(bx-ax)*.67,by-ay
    x,y=(px-ax)*.67,py-ay
    den=a*a+b*b
    t=max(0,min(1,(x*a+y*b)/den)) if den else 0
    return hypot(x-a*t,y-b*t)


def reverse_line_control(stock,poly,bounds,x,y,dx,dy,nx,ny):
    west,south,east,north=(bounds[0]-5000,bounds[1]-5000,bounds[2]+5000,bounds[3]+5000)
    refs=tuple(zip(poly,poly[1:]))
    lines=set()
    for cy in range(max(0,(south-y)//dy-1),min(ny,(north-y)//dy+2)):
        for cx in range(max(0,(west-x)//dx-1),min(nx,(east-x)//dx+2)):
            raw,n,*_=cell(stock,2,nx*cy+cx)
            for _,_,row in records(raw,n):
                if row.kind==190:
                    lines.update(tuple(sorted((a,b))) for a,b in zip(row.points,row.points[1:]) if a!=b)
    q=cos(radians((north+south)/200000))

    def distance_squared(p,a,b):
        x,y=(p[0]-a[0])*q,p[1]-a[1]
        u,v=(b[0]-a[0])*q,b[1]-a[1]
        f=max(0,min(1,(x*u+y*v)/(u*u+v*v))) if u or v else 0
        return (x-f*u)**2+(y-f*v)**2

    samples,hits=0,0
    total,near=0.,0.
    for a,b in sorted(lines):
        length=hypot((a[0]-b[0])*q,a[1]-b[1])
        parts=ceil(length/150)
        for i in range(parts):
            f=(i+.5)/parts
            p=(a[0]+f*(b[0]-a[0]),a[1]+f*(b[1]-a[1]))
            if not (west<=p[0]<=east and south<=p[1]<=north):
                continue
            samples+=1
            total+=length/parts
            if any(distance_squared(p,u,v)<=540**2 for u,v in refs):
                hits+=1
                near+=length/parts
    if not total:
        raise ValueError('no kind 190 line lengths in reviewed control box')
    return dict(kind=190,sample_pieces=samples,near_reference_pieces=hits,
                weighted_fraction_near_reference=round(near/total,5),
                padding_coordinate_units=5000,max_piece_coordinate_units=150)


def check(stock,public,*,reverse=False):
    if tuple(sha256(v).hexdigest() for v in (stock,public))!=PINS:
        raise ValueError('source SHA-256')
    out={}
    x,y,_,_,dx,dy,nx,ny=unpack_from('>8i',stock,100+76*2)
    for obj in json.loads(public)['features']:
        name,g=obj['properties'].get('name'),obj['geometry']
        if name not in NAMES or g['type']!='Polygon':
            continue
        poly=tuple((round(x*100000),round(y*100000)) for x,y,*_ in g['coordinates'][0])
        bounds=box(poly)
        a,b,c,d=bounds
        tests=poly[::max(1,len(poly)//48)]
        cases={}
        for cy in range(max(0,(b-y)//dy-1),min(ny,(d-y)//dy+2)):
            for cx in range(max(0,(a-x)//dx-1),min(nx,(c-x)//dx+2)):
                raw,n,*_=cell(stock,2,nx*cy+cx)
                for _,_,r in records(raw,n):
                    q=box(r.points)
                    segments=list(zip(r.points,r.points[1:]))
                    if not segments or not hitbox(bounds,q):
                        continue
                    ds=cases.setdefault(r.kind,[float('inf')]*len(tests))
                    for j,(px,py) in enumerate(tests):
                        if q[0]-2000<=px<=q[2]+2000 and q[1]-2000<=py<=q[3]+2000:
                            ds[j]=min(ds[j],min(distance(px,py,*p,*z) for p,z in segments))
        out[name]={'sample_vertices':len(tests),'hits_by_kind':{k:sum(v<=540 for v in vs) for k,vs in sorted(cases.items())}}
        if reverse:
            out[name]['reverse']=reverse_line_control(stock,poly,bounds,x,y,dx,dy,nx,ny)
    if set(out)!=set(NAMES):
        raise ValueError('missing pinned lake controls')
    return dict(samples=out,source_sha256=PINS[1],stock_sha256=PINS[0],level=2,
                tolerance_coordinate_units=540,scope='BIDIRECTIONAL_BOUNDED_PROXIMITY' if reverse else 'FORWARD_PROXIMITY_ONLY',
                area_codes_resolved=False,native_accepted=False,release='NO_GO')


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('stock',type=Path)
    p.add_argument('public',type=Path)
    p.add_argument('--reverse',action='store_true')
    a=p.parse_args()
    print(json.dumps(check(a.stock.read_bytes(),a.public.read_bytes(),reverse=a.reverse),sort_keys=True,indent=2))
