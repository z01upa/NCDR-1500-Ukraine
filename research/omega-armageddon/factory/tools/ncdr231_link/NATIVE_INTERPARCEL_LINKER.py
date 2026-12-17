"""Detached topology fixture only. No transport interpretation or OEM registry claim."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import zlib

from tools.NCDR223_PARCEL_TREE_BUILDER import Parcel, build
from tools.NCDR223_PARCEL_TREE_VALIDATOR import envelope
from tools.NCDR224_NATIVE_PARCEL_WRITER import encode_s0_runs, new_s0
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify


def encode_s2(points):
    # One absolute-point run per index; never relies on S0's unsigned-X deltas.
    return b"".join(struct.pack("<Hii", 0, *p) for p in points)


def _coincident_local_s0(local, external, edges):
    """Opt-in parcel-local structural evidence. Never resolve S2 by duplicate XY."""
    if not local or len(local) > 65535 or local != sorted(local):
        raise ValueError("S0 requires sorted bounded local coordinates")
    if any(type(x) is not int or type(y) is not int or
           not (-18000000 <= x <= 18000000 and -9000000 <= y <= 9000000)
           for x,y in local):
        raise ValueError("invalid fixed-point position")
    groups=Counter(local)
    if len(external) != len(set(external)) or set(external) & set(groups):
        raise ValueError("ambiguous external identity")
    for edge in edges:
        if len(edge)!=2: raise ValueError("invalid edge incidence")
        coords=[]
        for foreign,i in edge:
            pool=external if foreign else local
            if type(foreign) is not bool or type(i) is not int or not 0<=i<len(pool):
                raise ValueError("invalid keyed endpoint")
            coords.append(pool[i])
        if coords[0]==coords[1]:
            raise ValueError("coincident segment length has no verified encoding")
        if any(foreign for foreign,_ in edge) and any(
            not foreign and groups[local[i]]>1 for foreign,i in edge):
            raise ValueError("coincident local key touches an unresolved interparcel edge")
    return _encode_sorted_s0(local)


def _encode_sorted_s0(local):
    runs=[]
    for x,y in local:
        if not runs or not (0<=x-runs[-1][-1][0]<=65535 and -32768<=y-runs[-1][-1][1]<=32767):
            runs.append([])
        runs[-1].append((x,y))
    return encode_s0_runs(runs)

def parcel_bytes(local, external, edges, *, lab_local_coincident=False, lab_long_s4=False):
    if lab_long_s4:
        # Validate logical S0 before expanding each degree 5–7 head to two
        # physical slots. Duplicate XY here denotes a continuation, not a node.
        _coincident_local_s0(local,external,edges) if lab_local_coincident else new_s0(local)
        degree = Counter(idx for edge in edges for foreign, idx in edge if not foreign)
        expanded, physical = [], []
        for idx, point in enumerate(local):
            physical.append(len(expanded))
            expanded.append(point)
            if 5 <= degree[idx] <= 7:
                expanded.append(point)
        s0 = _encode_sorted_s0(expanded)
    else:
        physical = range(len(local))
    # Coincident logical nodes are restricted to detached parcel tests. link() still
    # requires unique coordinates for logical nodes and external matches.
    if not lab_long_s4:
        s0=_coincident_local_s0(local,external,edges) if lab_local_coincident else new_s0(local)
    inc = [[] for _ in local]
    s5 = bytearray()
    for eid, ends in enumerate(edges):
        flags = 0
        for side, (foreign, idx) in enumerate(ends):
            if foreign:
                flags |= 1 << (12 + side)
            else:
                inc[idx].append((eid, side))
        mapped = [idx if foreign else physical[idx] for foreign,idx in ends]
        s5.extend(struct.pack("<HHBBHHI", flags, 0, 255, 255, *mapped, 1))
    s4 = bytearray()
    for refs in inc:
        if lab_long_s4 and 5 <= len(refs) <= 7:
            n = len(refs)
            mask = sum(side << i for i, (_,side) in enumerate(refs))
            s4.extend(struct.pack("<4B" + "H"*n, n, mask, 0, 0,
                                  *(eid for eid,_ in refs)))
            s4.extend(bytes(16-2*n))
            continue
        if not 1 <= len(refs) <= 4:
            raise ValueError("lab degree must be 1..4")
        head = len(refs) | sum(side << (4+i) for i, (_, side) in enumerate(refs))
        s4.extend(struct.pack("<BB4H", head, 0, *([eid for eid, _ in refs]+[0]*(4-len(refs)))))
    secs = [s0, b"", encode_s2(external), b"", s4, s5] + [b""]*5
    slots = len(expanded) if lab_long_s4 else len(local)
    counts = [slots, 0, len(external), 0, slots, len(edges)] + [0]*5
    if len(edges) > 4096 or 46 + sum(map(len, secs)) > 65535:
        raise ValueError("lab edge or payload size")
    directory, offset = bytearray(), 46
    for s, n in zip(secs, counts):
        directory.extend(struct.pack("<HH", offset, n))
        offset += len(s)
    return bytes(directory)+bytes(2)+b"".join(secs)


def link(nodes, edges, owners, *, lab_long_s4=False, lab_coincident_s0=False):
    coordinate_counts = Counter(nodes.values())
    if nodes.keys() != owners.keys() or (not lab_coincident_s0 and len(coordinate_counts) != len(nodes)):
        raise ValueError("assignment must cover distinct quantized nodes")
    ids = defaultdict(list)
    for node in nodes:
        ids[owners[node]].append(node)
    for p in ids:
        ids[p].sort(key=lambda n:(nodes[n],n))
    local = {p: {node:i for i,node in enumerate(ls)} for p,ls in ids.items()}
    if lab_coincident_s0:
        coordinate_owners = defaultdict(set)
        for key, point in nodes.items():
            coordinate_owners[point].add(owners[key])
        if any(len(ps)>1 for ps in coordinate_owners.values()):
            raise ValueError("coincident logical nodes split across parcels")
    ext_ids, es = defaultdict(set), defaultdict(list)
    if len(edges) != len(set(map(frozenset,edges))):
        raise ValueError("ambiguous parallel or repeated coordinate edge")
    for u,v in sorted(tuple(sorted(pair)) for pair in edges):
        if u == v or u not in owners or v not in owners:
            raise ValueError("invalid logical edge")
        a,b = owners[u],owners[v]
        es[a].append((u,v))
        if nodes[u]==nodes[v]:
            raise ValueError("zero-length quantized edge")
        if a != b:
            if lab_coincident_s0 and (coordinate_counts[nodes[u]]>1 or coordinate_counts[nodes[v]]>1):
                raise ValueError("coincident logical node with interparcel incidence")
            es[b].append((u,v))
            ext_ids[a].add(v)
            ext_ids[b].add(u)
    results = {}
    for p, ls in ids.items():
        ext = sorted(ext_ids[p], key=nodes.__getitem__)
        extern = {key:i for i,key in enumerate(ext)}
        coord = [nodes[key] for key in ls]
        x,y = zip(*coord)
        box = (min(x),min(y),max(x),max(y))
        packed_edges = [tuple((False, local[p][key]) if key in local[p] else (True,extern[key])
                              for key in edge) for edge in es[p]]
        results[p] = (box, parcel_bytes(coord,[nodes[key] for key in ext],packed_edges, lab_long_s4=lab_long_s4,lab_local_coincident=lab_coincident_s0))
    return results


def container(parcels):
    header = bytearray(114)
    header[:13] = b"(*$SIEMENS&^)"
    header[13:18] = b"NO_GO"
    ordered = build([Parcel(k, box, None) for k,(box,_) in parcels.items()])
    n = len(ordered)
    cursor = 114+28*n
    table, streams = bytearray(), bytearray()
    for p in ordered:
        raw = parcels[p.key][1]
        packed = zlib.compress(raw,9)
        table.extend(struct.pack("<4iIHH",*p.rectangle,cursor,len(raw),len(packed)))
        streams.extend(packed)
        cursor += len(packed)
    struct.pack_into("<I",header,86,n)
    struct.pack_into("<4i",header,94,*envelope([p.rectangle for p in ordered]))
    struct.pack_into("<H",header,112,n)
    out = bytes(header + table + bytes(4*n) + streams)
    return out, [p.key for p in ordered]
