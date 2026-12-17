"""Compile the pinned 585-segment civilian cohort as non-drivable topology only."""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
from decimal import Decimal
import gzip
import hashlib
import json
from pathlib import Path
import zlib
from xml.etree import ElementTree as ET


from tools.ncdr231_partition.SPATIAL_PARTITIONER import plan
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import link,container
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify
from tools.NCDR224_INDEPENDENT_VERIFIER import read

NAME="Region.NON_DRIVABLE_FIXTURE.mp0lab"
def need(q,text):
    if not q: raise ValueError(text)
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(obj): return json.dumps(obj,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()
def readback(blob,nodes,picked,owners,*,lab_long_s4=False,lab_coincident_s0=False):
    v=verify(blob,lab_long_s4=lab_long_s4,lab_coincident_s0=lab_coincident_s0)
    if lab_coincident_s0:
        groups=defaultdict(list)
        for n,p in nodes.items(): groups[owners[n]].append((p,n))
        degree=Counter(n for pair in picked.values() for n in pair)
        by_box={tuple(p["bbox"]):p["ordinal"] for p in v["parcels"]}
        keys={}
        for group in groups.values():
            xs,ys=zip(*(p for p,_ in group))
            ordinal=by_box[(min(xs),min(ys),max(xs),max(ys))]
            slot=0
            for p,n in sorted(group):
                keys[n]=(ordinal,slot)
                slot+=2 if lab_long_s4 and degree[n]>=5 else 1
        expected={tuple(sorted((keys[a],keys[b]))) for a,b in picked.values()}
        need(v["logical_keyed_edges"]==sorted(expected),"independent physical head edge identities differ")
        need(v["logical_keyed_nodes"]==sorted((keys[n],p) for n,p in nodes.items()),"independent physical head identities differ")

    known_nodes=set(nodes.values())
    edges={tuple(sorted((nodes[a],nodes[b]))) for a,b in picked.values()}
    cut={tuple(sorted((nodes[a],nodes[b]))) for a,b in picked.values() if owners[a]!=owners[b]}
    need({tuple(map(tuple,r)) for r in v["logical_edges"]}==edges,"independent physical edge readback disagrees")
    need({tuple(map(tuple,r["coordinates"])) for r in v["links"]}==cut,"independent reciprocal interparcel readback disagrees")
    actually=set()
    parcel_s0=[]
    expected_s0=defaultdict(set)
    for k,point in nodes.items():
        expected_s0[owners[k]].add(point)
    s5=0
    packed=0
    unpacked=0
    max_payload=0
    for p in v["parcels"]:
        off,size=p["file_offset"],p["packed_size"]
        raw=zlib.decompress(blob[off:off+size]) # already bounded/verified by independent container reader
        g=read(raw)
        s0=frozenset(map(tuple,g["coordinates"]))
        parcel_s0.append(s0)
        actually.update(s0)
        need(all(e["length_word"]==1 and e["flags"] & ~0x3000 == 0 and e["opaque"]==b"\0\0\xff\xff"
                 for e in g["edges"]),"unexpected transport bits or metric value in geometry-only product")
        s5+=len(g["edges"])
        packed+=size
        unpacked+=len(raw)
        max_payload=max(max_payload,len(raw))
    need(set(parcel_s0)=={frozenset(points) for points in expected_s0.values()},
         "independent parcel membership differs from source partition")
    need(actually==known_nodes and s5==len(picked)+len(cut),"independent S0 identities or physical S5 record count differs")
    return dict(name=NAME, bytes=len(blob),sha256=sha(blob),
                independent_logical_edges=len(picked),independent_nodes=len(nodes),parcels=len(v["parcels"]),
                reciprocal_links=len(cut),physical_s5_records=s5,
                zlib_packed_payload_bytes=packed,unpacked_payload_bytes=unpacked,
                max_unpacked_payload_bytes=max_payload,traffic_directions_serialized=False,
                native_metric_values_serialized=False,native_turn_rules_serialized=False,
                s5_length_metadata="SYNTHETIC_SENTINEL_1_NOT_PHYSICAL_DISTANCE",
                independent_readback="SEPARATE_S0_S2_S4_S5_MP0_READER")
