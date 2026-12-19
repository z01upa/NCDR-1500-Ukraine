"""Independent source-plan and rectangle-clip oracle for the held OMEGA 007 FEA."""
from __future__ import annotations

from collections import Counter
from fractions import Fraction
from hashlib import sha256
import json
from struct import unpack_from


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest_rows(rows):
    h=sha256()
    for r in rows:
        h.update(json.dumps(r,separators=(",",":"),sort_keys=True,ensure_ascii=True,allow_nan=False).encode()+b"\n")
    return h.hexdigest()


def canonical_stroke(points):
    """Directed, exact polyline class; discard strictly forward subdivisions only."""
    stack=[]
    for x in points:
        need(not stack or stack[-1]!=x,"duplicate material vertex")
        while len(stack)>=2:
            a,b=stack[-2:]
            # Exact congruence and between; do not call the writer's reducer.
            u=(x[0]-a[0],x[1]-a[1])
            v=(b[0]-a[0],b[1]-a[1])
            if u[0]*v[1]!=u[1]*v[0]:
                break
            k=0 if u[0] else 1
            if not min(0,u[k])<v[k]<max(0,u[k]):
                break
            stack.pop()
        stack.append(x)
    return tuple(stack)


def clip_interval(a,b,rect):
    """Independent closed-box clipping, not the writer's global seam break splitter."""
    lo,hi=Fraction(0),Fraction(1)
    for i in (0,1):
        d=b[i]-a[i]
        if not d:
            if a[i]<rect[i] or a[i]>rect[i+2]:
                return None
            continue
        t1,t2=sorted((Fraction(rect[i]-a[i],d),Fraction(rect[i+2]-a[i],d)))
        lo,hi=max(lo,t1),min(hi,t2)
        if lo>=hi:
            return None
    return lo,hi


def nearest_even(value):
    base, remainder=divmod(value.numerator,value.denominator)
    return base + (2*remainder>value.denominator or
                   (2*remainder==value.denominator and base%2==1))


def inside(grid,p):
    w,s,pitchx,pitchy,nx,ny=grid
    return w<=p[0]<w+pitchx*nx and s<=p[1]<s+pitchy*ny


def rectangle_strokes(grid, points):
    """Traverse candidate closed rectangles and recover their positive intersections.

    This is a numerical oracle for the declared lab ownership policy. Local
    east/north ownership for a boundary-aligned segment is deduced from the
    positive-length intersection's candidate rectangle, not a claim about OEM.
    """
    west,south,dx,dy,nx,ny=grid
    xlast,ylast=west+nx*dx-1,south+ny*dy-1
    points=canonical_stroke(points)
    need(len(points)>1 and all(inside(grid,p) for p in points),"line escapes its declared grid")
    active=[]
    result=[]
    owner=None
    dropped=0
    seam=0
    for a,b in zip(points,points[1:]):
        x0,x1=sorted((a[0],b[0]))
        y0,y1=sorted((a[1],b[1]))
        columns=range((x0-west)//dx,(x1-west)//dx+1)
        rows=range((y0-south)//dy,(y1-south)//dy+1)
        need(len(columns)*len(rows)<=4096,"independent rectangle audit bound exhausted")
        aligned_x=(a[0]==b[0] and (a[0]-west)%dx==0 and a[0]>west)
        aligned_y=(a[1]==b[1] and (a[1]-south)%dy==0 and a[1]>south)
        positive=[]
        for i in columns:
            for j in rows:
                x,y=west+i*dx,south+j*dy
                rect=(x,y,min(xlast,x+dx),min(ylast,y+dy))
                span=clip_interval(a,b,rect)
                if span is not None:
                    positive.append((*span,j*nx+i,rect))
        last=None
        for left,right,cell,rect in sorted(positive):
            need(left==(Fraction(0) if last is None else last),"rational gap or double ownership")
            last=right
            x,y=a
            m,n=b[0]-x,b[1]-y
            p,q=tuple((nearest_even(x+t*m),nearest_even(y+t*n)) for t in (left,right))
            need(all(rect[0]<=u[0]<=rect[2] and rect[1]<=u[1]<=rect[3] for u in (p,q)),
                 "oracle cut left its closed rectangle")
            if p==q:
                dropped+=1
                continue
            seam+=bool(aligned_x or aligned_y)
            if cell==owner and active:
                need(active[-1]==p,"independent cuts lost directed continuity")
                active.append(q)
            else:
                if active:
                    result.append((owner,canonical_stroke(active)))
                    need(active[-1]==p,"shared seam endpoint changed across owners")
                owner,active=cell,[p,q]
        need(last==Fraction(1),"closed-rectangle traversal did not cover source interval")
    if active:
        result.append((owner,canonical_stroke(active)))
    need(result and result[0][1][0]==points[0] and result[-1][1][-1]==points[-1],
         "rendering endpoint differs from source edge")
    return tuple(result),dropped,seam


def verified_plan(plan, edges, degree, protected, policy):
    """Prove exact coverage of admitted keys and no coordinate-only chain aliases.

    Chain key shape [OSM way, OSM version, occurrence number]. Edge values are
    [source node A, B, wire XY A, B, class, frozen typed RD], not FEA row indices.
    """
    grids=plan["grids"]
    layers=plan["layers"]
    need(len(layers)==len(grids)==4 and not layers[0],"L0 must remain the graph's detailed lane")
    result=Counter()
    facts={}
    for level in (1,2,3):
        expected={k for k,e in edges.items() if level<=policy["coarsest_visible_level"][e[4]]}
        seen=set()
        records={}
        dropped=seams=0
        rank=policy["style_by_level"][level-1]
        for feature in layers[level]:
            # Reconstruct exact source ordinals; do not trust supplied coordinates or bounds.
            key_atoms=feature["id"].split(":")
            need(len(key_atoms)==4 and all(x.isdecimal() and x==str(int(x)) for x in key_atoms),
                 "noncanonical source display identity")
            way,v,first,leng=map(int,key_atoms)
            need(1<=leng<=policy["max_chain_edges"] and feature["kind"]=="line190" and
                 (feature["subtype"],feature["mask"])==tuple(rank) and len(feature["parts"])==1,
                 "unexpected coarsening, geometry kind, or palette")
            keys=[(way,v,first+i) for i in range(leng)]
            need(all(k in expected and k not in seen for k in keys),"unknown, hidden, or duplicated source occurrence")
            seen.update(keys)
            rows=[edges[k] for k in keys]
            for a,b in zip(rows,rows[1:]):
                node=a[1]
                need(node==b[0] and a[3]==b[2] and a[4:]==b[4:] and
                     degree[node]==2 and node not in protected,
                     "geometric alignment cannot override typed topology or a protected junction")
            inferred=(rows[0][2],*(x[3] for x in rows))
            need(tuple(map(tuple,feature["parts"][0]))==inferred,"plan is not the source's exact ordered geometry")
            fragments,omitted,seam=rectangle_strokes(grids[level],inferred)
            dropped+=omitted;seams+=seam
            for cell,piece in fragments:
                result[(level,cell,rank[0],rank[1],piece)]+=1
            records[leng]=records.get(leng,0)+1
        need(seen==expected,"missing source-class coverage")
        facts[str(level)]={"admitted_occurrences":len(seen),"directed_source_key_sha256":digest_rows(sorted(seen)),
                           "retained_chains":sum(records.values()),"chain_sizes":dict(sorted(records.items())),
                           "rounded_point_only":dropped,"seam_aligned_material_intervals":seams}
    return result,facts


def verify(blob, plan, edges, degree, protected, policy, independent_decoder):
    need(len(blob)>=404,"truncated FEA descriptors")
    # Also prove descriptor/keys: plausible-looking strokes with an edited grid
    # could be decoded into valid rectangles but are not this plan.
    for i,g in enumerate(plan["grids"]):
        w,s,dx,dy,nx,ny=g
        start=100+i*76
        dims=unpack_from(">8i",blob,start)
        need(dims==(w,s,w+nx*dx-1,s+ny*dy-1,dx,dy,nx,ny),"binary grid differs from committed plan")
        keys=plan["keys"][i]
        need(unpack_from(">"+str(len(keys))+"I",blob,start+40)==tuple(keys),"binary scale keys differ")
    rows,spans,wire=independent_decoder(blob)
    expected, facts=verified_plan(plan,edges,degree,protected,policy)
    got=Counter()
    for row in rows:
        need(row.kind==190,"unexpected non-road geometry record")
        for stroke in row.points:
            got[(row.level,row.cell,row.subtype,row.mask,canonical_stroke(stroke))]+=1
    need(got==expected,"actual decoded FEA has missing, added, bridged, mis-owned, or hidden geometry")
    # Only canonical directed, typed-to-projection-downstream fingerprints
    # become public. Multiple source paths drawn with identical geometry retain
    # their multiplicity and cannot be reinterpreted as a routable connection.
    dupe=sum(v-1 for v in got.values() if v>1)
    material=sum(got.values())
    return {"schema":"omega007-independent-graph-lod-on-wire-v1","status":"NO_GO",
            "rectangle_clipper_not_writer":True,"canonical_directed_stroke_multiplicity_exact":True,
            "source_accounting":facts,"array_sha256":digest_rows(sorted(got.items())),
            "wire":wire,"checked_cells":len(spans),"checked_records":len(rows),
            "decoded_directed_strokes":material,"duplicate_geometry_multiplicity_preserved":dupe,
            "physical_draw_or_route_verified":False}
