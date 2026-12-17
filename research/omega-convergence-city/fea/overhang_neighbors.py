"""Profile only closed-cell overhangs, retaining all original data locally."""
from collections import Counter
from fractions import Fraction
from pathlib import Path
import hashlib, json, struct, sys
from fea_records import cell, records

def strict_hit(a,b,box):
    if a==b:return False
    lo,hi=Fraction(0),Fraction(1)
    for p,q,low,high in zip(a,b,box[:2],box[2:]):
        if p==q:
            if not low<p<high:return False
        else:
            u,v=sorted((Fraction(low-p,q-p),Fraction(high-p,q-p)))
            lo,hi=max(lo,u),min(hi,v)
    return lo<hi

def shape(r):
    return min(r.points,tuple(reversed(r.points)))

def analyze(d):
    pin=hashlib.sha256(d).hexdigest()
    if pin!='c5b602bc7b11b5788b7e7222593f7ec27391e695f563245398ddda5ac5c8e0eb':
        raise ValueError('unexpected original file hash')
    total=Counter()
    for l in range(4):
        x,y,X,Y,dx,dy,nx,ny=struct.unpack_from('>8i',d,100+76*l)
        def box(i):
            s,t=i%nx,i//nx
            return (x+s*dx,y+t*dy,x+(s+1)*dx,y+(t+1)*dy)
        for i in range(nx*ny):
            buf,num,*_=cell(d,l,i)
            if not num:continue
            a,b,c,e=box(i)
            for _,__,f in records(buf,num):
                if all(a<=u<=c and b<=v<=e for u,v in f.points):continue
                total['overhang']+=1
                total['closed_geometry']+=f.points[0]==f.points[-1]
                total['named']+=bool(f.label)
                total['all_vertices_in_declared_global_extent']+=all(x<=u<=X and y<=v<=Y for u,v in f.points)
                outside=lambda pt:not(a<=pt[0]<=c and b<=pt[1]<=e)
                total['outside_has_endpoint']+=outside(f.points[0]) or outside(f.points[-1])
                total['outside_has_internal_vertex']+=any(map(outside,f.points[1:-1]))
                total['west']+=any(u<a for u,v in f.points)
                total['east']+=any(u>c for u,v in f.points)
                total['south']+=any(v<b for u,v in f.points)
                total['north']+=any(v>e for u,v in f.points)
                total['has_exact_owner_boundary_vertex']+=any(a<=u<=c and b<=v<=e and (u in (a,c) or v in (b,e)) for u,v in f.points)
                rel=set()
                ir,jr=i%nx,i//nx
                for s in range(max(0,ir-1),min(nx,ir+2)):
                    for t in range(max(0,jr-1),min(ny,jr+2)):
                        q=t*nx+s
                        if q==i:continue
                        qb=box(q)
                        if not any(strict_hit(p,r,qb) for p,r in zip(f.points,f.points[1:])):continue
                        total['strict_neighbor_crossings']+=1
                        ib,n,*_=cell(d,l,q)
                        rel.add('neighbor_crossed')
                        rel.add('has_neighbor_records' if n else 'empty_neighbor_crossed')
                        total['crossings_with_neighbor_records' if n else 'crossings_into_empty_neighbor']+=1
                        edges={tuple(sorted((p,r))) for p,r in zip(f.points,f.points[1:]) if strict_hit(p,r,qb)}
                        for _,__,g in records(ib,n):
                            match=(f.kind,f.subtype,f.label)==(g.kind,g.subtype,g.label)
                            if not match:continue
                            if shape(g)==shape(f):rel.add('matching_full_shape')
                            if edges.intersection(tuple(sorted((p,r))) for p,r in zip(g.points,g.points[1:])):
                                rel.add('matching_exact_crossing_segment')
                            if not f.label:continue
                            rel.add('same_typed_name')
                            if set((f.points[0],f.points[-1])).intersection((g.points[0],g.points[-1])):
                                rel.add('same_typed_name_and_endpoint')
                total.update(rel)
    for k in ('matching_full_shape','matching_exact_crossing_segment','same_typed_name_and_endpoint'):
        total[k]+=0
    return dict(stock_sha256=pin,counts=dict(total),scope='Original readback and exact-rational neighbor intersection only. Coincident geometry is not object identity. No clipping, padding, or CID acceptance inferred.',release='NO_GO')

if __name__=='__main__':
    print(json.dumps(analyze(Path(sys.argv[1]).read_bytes()),sort_keys=True,indent=2))
