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

def source_plan(doc):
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
    return grid,scales,rows

def verify_plan(data, plan):
    grid,scales,rows=plan
    levels=audit(data,True)
    need(not any(data[:88]) and struct.unpack_from('>I',data,88)==(4,))
    carry=[0]*4
    for l,report in enumerate(levels):
        x,y,dx,dy,nx,ny=grid
        need(struct.unpack_from('>8i',data,100+76*l)==(x,y,x+nx*dx-1,y+ny*dy-1,dx,dy,nx,ny))
        grouped={}
        for _,owner,f in rows[l]:
            grouped.setdefault(owner,[]).append([f.kind,f.flags,f.subtype,list(f.anchor),f.mask,f.label.hex(),list(f.points)])
        need(report['geometry']==[[k,grouped[k]] for k in sorted(grouped)])
        offset=136+76*l
        n=len(scales[l])
        need(not any(data[offset-4:offset]) and not any(data[offset+20:offset+36]))
        carry[:n]=scales[l]
        need(struct.unpack_from('>5I',data,offset)==(n,*carry))
    return [l['records'] for l in levels]

def compile_data(doc):
    plan=source_plan(doc)
    grid,scales,rows=plan
    data=build([grid]*4,scales,rows)
    return data,verify_plan(data,plan)

def source_json(path):
    def unique(pairs):
        d=dict(pairs)
        if len(d)!=len(pairs):
            raise ValueError("duplicate JSON key")
        return d
    return json.loads(path.read_bytes(),object_pairs_hook=unique)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    subs=p.add_subparsers(dest='mode',required=True)
    d=subs.add_parser('demo')
    d.add_argument('output',type=Path)
    d.add_argument('--count',type=int,default=1000)
    b=subs.add_parser('build')
    b.add_argument('source',type=Path)
    b.add_argument('output',type=Path)
    v=subs.add_parser('verify')
    v.add_argument('source',type=Path)
    v.add_argument('output',type=Path)
    a=p.parse_args()
    t=time.monotonic()
    if a.mode=='verify':
        raw=a.output.read_bytes()
        counts=verify_plan(raw,source_plan(source_json(a.source)))
    else:
        raw,counts=compile_data(demo(a.count) if a.mode=='demo' else source_json(a.source))
        with a.output.open('xb') as f: f.write(raw)
        need(a.output.read_bytes()==raw)
    print('SYNTHETIC_NO_GO',counts,len(raw),hashlib.sha256(raw).hexdigest(),round(time.monotonic()-t,3))
