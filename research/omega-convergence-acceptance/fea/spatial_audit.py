"""Original FEA ownership audit; emits aggregates, not geometries or names."""
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from fea_records import cell, records


def interior(a, b, box):
    if a == b:
        return False
    lo, hi = Fraction(0), Fraction(1)
    for i in (0, 1):
        d = b[i]-a[i]
        if not d:
            if not box[i] < a[i] < box[i+2]:
                return False
        else:
            start, stop = sorted(Fraction(box[j]-a[i], d) for j in (i, i+2))
            lo, hi = max(lo,start), min(hi,stop)
    return lo < hi


def census(data):
    digest = sha256(data).hexdigest()
    known = ("total", "anchor_halfopen", "first_halfopen", "mincorner_halfopen",
             "all_vertices_halfopen", "all_vertices_closed", "strict_spill",
             "strict_spill_hits_owner_interior", "strict_spill_touches_neighbor_interior")
    out = []
    for level in range(4):
        x,y,X,Y,dx,dy,nx,ny = struct.unpack_from(">8i",data,100+76*level)
        if ((X-x)//dx+1,(Y-y)//dy+1)!=(nx,ny):
            raise ValueError("unsupported grid formula")
        directory = struct.unpack_from(">I",data,172+76*level)[0]
        totals = defaultdict(Counter)
        for index in range(nx*ny):
            count = struct.unpack_from(">H",data,directory+10*index+8)[0]
            if not count:
                continue
            buf,num,*_ = cell(data,level,index)
            ix,iy=index%nx,index//nx
            x0,y0=x+ix*dx,y+iy*dy
            x1,y1=x0+dx,y0+dy
            box=(x0,y0,x1,y1)
            def owned(a,b):
                return x0<=a<x1 and y0<=b<y1
            for _,_,f in records(buf,num):
                k = str(f.kind)
                c = totals[k]
                c["total"]+=1
                c["anchor_halfopen"]+=owned(*f.anchor)
                c["first_halfopen"]+=owned(*f.points[0])
                xa=min(a for a,b in f.points)
                ya=min(b for a,b in f.points)
                xb=max(a for a,b in f.points)
                yb=max(b for a,b in f.points)
                c["mincorner_halfopen"]+=owned(xa,ya)
                c["all_vertices_halfopen"]+=owned(xa,ya) and owned(xb,yb)
                closed=x0<=xa<=xb<=x1 and y0<=ya<=yb<=y1
                c["all_vertices_closed"]+=closed
                if closed:
                    continue
                c["strict_spill"]+=1
                segments=tuple(zip(f.points,f.points[1:]))
                c["strict_spill_hits_owner_interior"]+=any(interior(a,b,box) for a,b in segments)
                adjacent=((x0+ox*dx,y0+oy*dy,x1+ox*dx,y1+oy*dy)
                          for ox in (-1,0,1) for oy in (-1,0,1)
                          if (ox or oy) and 0<=ix+ox<nx and 0<=iy+oy<ny)
                c["strict_spill_touches_neighbor_interior"]+=any(
                    interior(a,b,n) for n in adjacent for a,b in segments)
        combined = Counter()
        for c in totals.values():
            combined.update(c)
        if combined["all_vertices_closed"]+combined["strict_spill"]!=combined["total"]:
            raise ValueError("unaccounted feature")
        out.append({"level":level,"grid":{"pitch":[dx,dy],"dimensions":[nx,ny]},
                    "all":{key:combined[key] for key in known},
                    "by_kind":{k:{key:totals[k][key] for key in known} for k in sorted(totals)}})
    return {"stock_sha256":digest,"levels":out}


def controls():
    box=(0,0,4,4)
    if not interior((-1,2),(5,2),box):
        raise AssertionError("interior crossing not detected")
    if interior((-1,0),(5,0),box) or interior((-1,1),(1,-1),box):
        raise AssertionError("seam/tangent falsely counted as interior")


if __name__=="__main__":
    controls()
    print(json.dumps({"scope":"original ownership and strict interior; not native renderer",
                      "stock":[census(Path(p).read_bytes()) for p in sys.argv[1:]]},indent=2))
