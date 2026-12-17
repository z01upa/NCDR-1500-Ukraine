"""Independently read physical MP0 and reciprocal topology. No imports from linker."""
from collections import defaultdict
from hashlib import sha256
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.NCDR223_PARCEL_TREE_VALIDATOR import envelope, geometric
import zlib


def digest(b):
    return sha256(b).hexdigest()


def verify(data, *, serialized_lab=False, lab_long_s4=False, lab_coincident_s0=False):
    def n(a,b,signed=False):
        return int.from_bytes(data[a:a+b],"little",signed=signed)
    if len(data)<114 or data[:13]!=b"(*$SIEMENS&^)":
        raise ValueError("MP0 marker")
    count=n(86,4)
    if not 1 <= count <= 128 or count!=n(112,2) or 114+28*count>len(data):
        raise ValueError("catalog count")
    if any(data[114+24*count:114+28*count]):
        raise ValueError("unsupported table trailer")
    cursor=114+28*count
    boxes,rows=[],[]
    seen_nodes, seen_edges = {}, defaultdict(list)
    coord_heads, keyed_pending, local_coords = defaultdict(list), [], {}
    for i in range(count):
        j=114+24*i
        box=tuple(n(j+k,4,True) for k in (0,4,8,12))
        off,unpacked,size=n(j+16,4),n(j+20,2),n(j+22,2)
        if off!=cursor or not size or not unpacked or off+size>len(data):
            raise ValueError("invalid extent")
        packed=data[off:off+size]
        dec=zlib.decompressobj()
        try:
            raw=dec.decompress(packed,unpacked+1)
        except zlib.error as e:
            raise ValueError("bad zlib") from e
        if len(raw)!=unpacked or not dec.eof or dec.unconsumed_tail or dec.unused_data:
            raise ValueError("bad compressed stream boundaries")
        g=read(raw)
        if any(g["sections"][k] or g["index"][k][1] for k in (1,3,6,7,8,9,10)):
            raise ValueError("unsupported sections")
        xy,s2=g["coordinates"],g["secondary"]
        heads=g["nodes"]
        logical_xy=[xy[idx] for idx in heads] if lab_long_s4 else xy
        if lab_long_s4 and any(xy[idx+1]!=xy[idx] for idx,node in heads.items() if len(node["prefix"])==4):
            raise ValueError("continuation coordinate mismatch")
        if (not xy or (not lab_coincident_s0 and len(set(logical_xy))!=len(logical_xy)) or len(set(s2))!=len(s2)
                or any(not (-18000000<=x<=18000000 and -9000000<=y<=9000000) for x,y in xy+s2)):
            raise ValueError("unsupported coordinates")
        x,y=zip(*xy)
        if box!=(min(x),min(y),max(x),max(y)):
            raise ValueError("catalog bbox mismatch")
        for b in boxes:
            if max(b[0],box[0])<=min(b[2],box[2]) and max(b[1],box[1])<=min(b[3],box[3]):
                raise ValueError("overlapping boxes")
        boxes.append(box)
        for idx in (heads if lab_long_s4 else range(len(xy))):
            p=xy[idx]
            if lab_coincident_s0:
                if coord_heads[p] and coord_heads[p][0][0]!=i:
                    raise ValueError("coincident group split across parcels")
                coord_heads[p].append((i,idx))
                local_coords[i,idx]=p
                continue
            if p in seen_nodes:
                raise ValueError("duplicate logical coordinate")
            seen_nodes[p]=(i,idx)
        used=set()
        for eid,e in enumerate(g["edges"]):
            if serialized_lab:
                if e["flags"] & ~0x3300 or e["opaque"][:2]!=b"\0\0" or not 0<e["length_word"]<2**31:
                    raise ValueError("outside bounded serialized S5 control profile")
            elif e["flags"] & ~0x3000 or e["opaque"]!=b"\0\0\xff\xff" or e["length_word"]!=1:
                raise ValueError("unexpected test profile")
            if sum(f for f,_ in e["ends"])>1:
                raise ValueError("two external endpoints")
            endpoints=[]
            for side,(foreign,idx) in enumerate(e["ends"]):
                if foreign:
                    used.add(idx)
                    endpoints.append(s2[idx])
                    continue
                endpoints.append(xy[idx])
                refs=g["nodes"][idx]["refs"]
                prefix=g["nodes"][idx]["prefix"]
                lane=refs.index(eid)
                if lab_long_s4 and len(prefix)==4:
                    invalid=prefix[0]!=len(refs) or bool(prefix[1]>>len(refs)) or any(prefix[2:]) or ((prefix[1]>>lane)&1)!=side
                else:
                    invalid=len(prefix)!=2 or prefix[1] or ((prefix[0]>>(4+lane))&1)!=side
                if invalid or any(g["nodes"][idx]["suffix"]):
                    raise ValueError("wrong local side")
            if endpoints[0]==endpoints[1]:
                raise ValueError("collapsed edge")
            details=(i,eid,list(zip(endpoints,e["ends"])))
            if lab_coincident_s0:
                keyed_pending.append(details)
            else:
                seen_edges[tuple(sorted(endpoints))].append(details)
        if used!=set(range(len(s2))):
            raise ValueError("unused external slot")
        rows.append(dict(ordinal=i,bbox=box,file_offset=off,packed_size=size,unpacked_size=unpacked,
                         packed_sha256=digest(packed),payload_sha256=digest(raw),s0_count=len(xy),s2_count=len(s2),
                         s2_xyz=s2,s5_count=len(g["edges"])))
        if lab_long_s4:
            rows[-1]["s4_logical_head_count"]=len(heads)
        cursor+=size
    root=tuple(n(j,4,True) for j in (94,98,102,106))
    if cursor!=len(data) or envelope(boxes)!=root or geometric(boxes,root):
        raise ValueError("container root, placement, or EOF")
    if lab_coincident_s0:
        keyed=defaultdict(list)
        for i,eid,points in keyed_pending:
            identities=[]
            cross=any(foreign for _,(foreign,_) in points)
            for xy,(foreign,idx) in points:
                candidates=coord_heads.get(xy, [])
                if cross and len(candidates)!=1:
                    raise ValueError("cross edge touches absent or ambiguous XY")
                head=candidates[0] if foreign else (i,idx)
                if (head[0]!=i)!=foreign or local_coords.get(head)!=xy:
                    raise ValueError("wrong endpoint domain")
                identities.append(head)
            keyed[tuple(sorted(identities))].append((i,eid,points,identities))
        links=[]
        logical=[]
        for keys,reps in sorted(keyed.items()):
            owners={i for i,_ in keys}
            if len(reps)!=len(owners) or {r[0] for r in reps}!=owners:
                raise ValueError("missing reciprocal or duplicate keyed edge")
            coords=tuple(sorted(local_coords[k] for k in keys))
            logical.append(coords)
            if len(owners)==2:
                if reps[0][3]!=reps[1][3]:
                    raise ValueError("reciprocal endpoint orientation mismatch")
                links.append(dict(coordinates=coords,records=[dict(ordinal=i,edge=e,ordered_endpoints=pts)
                                                             for i,e,pts,_ in reps]))
        return dict(file_sha256=digest(data),size=len(data),logical_edges=sorted(logical),
                    logical_keyed_edges=sorted(keyed),logical_keyed_nodes=sorted(local_coords.items()),
                    logical_edge_count=len(keyed),parcels=rows,links=links)
    links=[]
    for coords,rep in sorted(seen_edges.items()):
        if any(p not in seen_nodes for p in coords):
            raise ValueError("external coordinate has no S0")
        owners={seen_nodes[p][0] for p in coords}
        if len(rep)!=len(owners) or {i for i,_,_ in rep}!=owners:
            raise ValueError("missing reciprocal incidence")
        for i,_,points in rep:
            if any(foreign==(seen_nodes[p][0]==i) for p,(foreign,_) in points):
                raise ValueError("wrong endpoint domain")
        if len(owners)==2:
            if lab_long_s4 and [p for p,_ in rep[0][2]] != [p for p,_ in rep[1][2]]:
                raise ValueError("reciprocal endpoint orientation mismatch")
            links.append(dict(coordinates=coords,records=[dict(ordinal=i,edge=e,ordered_endpoints=pts)
                                                       for i,e,pts in rep]))
    return dict(file_sha256=digest(data),size=len(data),logical_edges=sorted(seen_edges),
                logical_edge_count=len(seen_edges),parcels=rows,links=links)
