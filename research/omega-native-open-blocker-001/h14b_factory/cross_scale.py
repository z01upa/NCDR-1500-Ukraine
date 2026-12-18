"""Exact geometric correspondences, not road-class inference or fuzzy geometry."""
import argparse
from collections import Counter
import hashlib
import json
import struct

from map_open import as_reader, fea, need
from taxonomy import cells, from_iso, raw_records


def unoriented(p):
    return min(p,p[::-1])


def points(raw,count):
    if count<2:
        raise ValueError("expected line/station shape")
    x,y=struct.unpack_from(">ii",raw)
    pp=[(x,y)]
    for dx,dy in struct.iter_unpack(">hh",raw[8:]):
        x,y=x+dx,y+dy
        pp.append((x,y))
    need(len(pp)==count,"point count mismatch")
    return tuple(pp)


def cross(blob):
    rows=[]
    for level,descriptor in enumerate(fea(as_reader(blob),len(blob))["levels"]):
        raw=Counter()
        wires={20:[],26:[]}
        for _,_,_,b,n in cells(blob,descriptor):
            for k,flags,sub,np,x,y,mask,pos,start,end in raw_records(b,n):
                if k not in wires:
                    continue
                label=b[pos+17:start].rstrip(b"\0 ")
                pts=points(b[start:end],np)
                wires[k].append((pts,x,y,flags,sub,label,mask))
        rows.append(wires)
    def compare(a,b):
        def shape(rows): return Counter(unoriented(p) for p,*_ in rows)
        def exact(rows): return Counter(r[:5] for r in rows)
        def named(rows): return Counter(r[:6] for r in rows)
        A,B=shape(a),shape(b)
        return {"left":len(a),"right":len(b),"exact_unoriented":sum((A&B).values()),
                "exact_direction_anchor_flags_subtype":sum((exact(a)&exact(b)).values()),
                "including_label":sum((named(a)&named(b)).values())}
    return {
        "type20": [{"records":len(l[20]),"distinct_shapes":len({unoriented(row[0]) for row in l[20]}),
                    "named":sum(bool(row[5]) for row in l[20]),
                    "masks":dict(Counter(row[6] for row in l[20]))} for l in rows],
        "type26": [{"records":len(l[26]),"named":sum(bool(row[5]) for row in l[26]),
                    "masks":dict(Counter(row[6] for row in l[26]))} for l in rows],
        "type26_pairs":{f"{i}:{j}":compare(rows[i][26],rows[j][26])
                       for i in range(4) for j in range(i+1,4)},
        "type20_L0_vs_type26_L0":compare(rows[0][20],rows[0][26]),
    }


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original",action="append",required=True)
    a=p.parse_args()
    out={}
    for item in a.original:
        k,path=item.split("=",1)
        out[k]=cross(from_iso(k,path))
    print(json.dumps({"release":"NO_GO","originals":out,
                      "boundary":"exact FEA shape join; does not identify road class"},
                      indent=2,sort_keys=True))


if __name__=="__main__":
    main()
