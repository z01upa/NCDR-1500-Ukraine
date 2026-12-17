"""Explicit FEA synthetic compilation with independent geometry readback."""
from pathlib import Path
import argparse, json, hashlib, sys, struct, time
sys.path.insert(0,str(Path(__file__).resolve().parent))
from selected import build
from fea_records import Feature
from inner_audit import audit

def need(ok):
    if not ok: raise ValueError("outside explicit synthetic profile")

def point(p):
    need(len(p)==2 and all(type(v) is int and -2**31<=v<2**31 for v in p))
    return tuple(p)

def demo(n):
    need(1<=n<=120000)
    rows=[]
    for i in range(n):
        cell=i%256
        x=-512+cell%16*64
        y=-512+cell//16*64
        poi=i%8==7
        g=dict(type='Point',coordinates=[x,y]) if poi else dict(type='LineString',coordinates=[[x+2,y+2],[x+1,y+8],[x+64,y+4]])
        masks=[None,5,2,8] if poi else [10,5,2,8]
        p=dict(kind=195 if poi else 20+i%8,anchor=[x,y],masks=masks,label='Q'*35 if i%11==0 else str(i))
        rows.append(dict(type='Feature',id=i,geometry=g,properties=p))
    return dict(type='FeatureCollection',features=rows,grid=[-512,-512,64,64,16,16],
                scales=[[1,2,3,4],[5,6,7],[8,9],[10,11,12,13]])

def compile_data(doc):
    need(doc['type']=='FeatureCollection' and doc['features'])
    grid=doc['grid']
    x,y,dx,dy,nx,ny=grid
    need(all(type(v) is int for v in grid) and min(dx,dy,nx,ny)>0 and nx*ny<=1000000)
    scales=doc['scales']
    need(list(map(len,scales))==[4,3,2,4])
    rows=[[] for _ in scales]
    keys=set()
    for obj in doc['features']:
        key,g,p=obj['id'],obj['geometry'],obj['properties']
        need(obj['type']=='Feature' and type(key) in (str,int) and key not in keys)
        keys.add(key)
        kind=p['kind']
        need(type(kind) is int and (kind==195 or 20<=kind<=26))
        poi=kind==195
        need(g['type']==('Point' if poi else 'LineString'))
        pts=(point(g['coordinates']),)*2 if poi else tuple(map(point,g['coordinates']))
        need(2<=len(pts)<=1024)
        anchor=point(p['anchor'])
        a,b=pts[0] if poi else anchor
        u,v=(a-x)//dx,(b-y)//dy
        need(0<=u<nx and 0<=v<ny and len(p['masks'])==4 and any(p['masks']))
        for level,m in enumerate(p['masks']):
            if m is None:continue
            f=Feature(kind,7 if poi else 0,0,anchor,m,p['label'].encode('ascii'),pts)
            rows[level].append((key,v*nx+u,f))
    data=build([grid]*4,scales,rows)
    levels=audit(data,True)
    for l,report in enumerate(levels):
        grouped={}
        for _,owner,f in rows[l]:
            grouped.setdefault(owner,[]).append([f.kind,f.flags,f.subtype,list(f.anchor),f.mask,f.label.hex(),list(f.points)])
        need(report['geometry']==[[k,grouped[k]] for k in sorted(grouped)])
        offset=136+76*l
        n=len(scales[l])
        need(struct.unpack_from('>'+str(n+1)+'I',data,offset)==(n,*scales[l]))
    return data, [l['records'] for l in levels]

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    subs=p.add_subparsers(dest='mode',required=True)
    d=subs.add_parser('demo')
    d.add_argument('output',type=Path)
    d.add_argument('--count',type=int,default=1000)
    b=subs.add_parser('build')
    b.add_argument('source',type=Path)
    b.add_argument('output',type=Path)
    a=p.parse_args()
    t=time.monotonic()
    raw,counts=compile_data(demo(a.count) if a.mode=='demo' else json.loads(a.source.read_bytes()))
    with a.output.open('xb') as f: f.write(raw)
    need(a.output.read_bytes()==raw)
    print('SYNTHETIC_NO_GO',counts,len(raw),hashlib.sha256(raw).hexdigest(),round(time.monotonic()-t,3))
