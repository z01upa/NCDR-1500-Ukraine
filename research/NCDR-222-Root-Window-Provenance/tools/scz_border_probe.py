#!/usr/bin/env python3
"""Targeted read-only cross-block SCZ evidence, not a replacement decoder."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0
from tools.first_street_gate import digest

TARGETS = {4237: (530,532,534,535,536,537,538,539,541,543), 16953:(97,)}
SCZ="d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a"

def compare(source, topology):
    if digest(source)!=SCZ:
        raise ValueError("requires pinned SCZ original")
    sys.path.insert(0,str(topology))
    from topology_decoder import coordinate_tables
    locs=defaultdict(list)
    out={}
    for b,ids in TARGETS.items():
        raw=mp0.raw_block(source,b)
        primary,_=coordinate_tables(raw)
        for n in ids:
            key=(b,n)
            locs[primary[n]].append(key)
            out[key]={"block":b,"node":n,"xy":primary[n],"foreign_edges":[]}
    k=mp0._key(source)
    _,rows,issues=mp0._index(k)
    scanned=[]
    with source.open("rb") as stream:
        for bid,(x,y,X,Y,*_) in enumerate(rows):
            if not any(x-32000<=a<=X+32000 and y-32000<=b<=Y+32000 for a,b in locs):
                continue
            scanned.append(bid)
            _,raw=mp0._one(stream,rows,issues,bid)
            main,backup=coordinate_tables(raw)
            s,c=zip(*struct.iter_unpack("<HH",raw[:44]))
            for edge,row in enumerate(struct.iter_unpack("<5HI",raw[s[5]:s[6]])):
                for i,f in ((3,0x1000),(4,0x2000)):
                    is_secondary=bool(row[0]&f)
                    coord=(backup if is_secondary else main)[row[i]]
                    for key in locs.get(coord,()):
                        if key[0]!=bid:
                            out[key]["foreign_edges"].append({"block":bid,"edge":edge,
                                "secondary_endpoint":is_secondary})
    if digest(source)!=SCZ:
        raise ValueError("original changed")
    return {"scope":"Coordinate matches corroborate a cross-block exception; no raw reference code is resolved.",
            "input_sha256":SCZ,"nearby_blocks_scanned":scanned,"nodes":list(out.values())}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    p.add_argument("topology",type=Path)
    a=p.parse_args()
    print(json.dumps(compare(a.source,a.topology),indent=2))
