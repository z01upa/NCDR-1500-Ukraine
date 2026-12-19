"""Original-stock differential: is unique local S4 support sufficient for explicit IL?"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
from io import BytesIO
import json
from mmap import mmap, ACCESS_READ
from pathlib import Path
from struct import iter_unpack, unpack_from
import sys

from mf3_intersection_witness import need, in_box

PROFILES = {"CD_7184":b"BNLZ", "CD_7188":b"UKZ"}
WIDTH=4096


def stock_files(iso, reader):
    with iso.open('rb') as f, mmap(f.fileno(),0,access=ACCESS_READ) as mm:
        pv=mm[16*reader.SECTOR:17*reader.SECTOR]
        tag=pv[40:72].decode("ascii").strip()
        need(tag in PROFILES and pv[:7]==b"\x01CD001\x01" and
             reader.dual(pv,128,'H')==reader.SECTOR, "not a covered original map medium")
        iso_sha=sha256(mm).hexdigest()
        need(iso_sha==reader.KNOWN[tag][0], "unexpected original ISO SHA-256")
        root=reader.entries(mm,reader.rec(pv[156:156+pv[156]]))
        db=reader.entries(mm,root[b"DB"])
        result={}
        for ext in ("MP0","RD","IOF","IL"):
            _,lba,n,fl=db[(PROFILES[tag][:-1] if ext=="RD" else PROFILES[tag])+b"."+ext.encode()]
            need(not fl&2 and 0<n<=256<<20 and lba*reader.SECTOR+n<=len(mm),
                 "invalid DB extent")
            result[ext]=mm[lba*reader.SECTOR:lba*reader.SECTOR+n]
    hashes={k:sha256(v).hexdigest() for k,v in result.items()}
    need(hashes["MP0"]==reader.KNOWN[tag][1], "unexpected original MP0 SHA")
    return tag,iso_sha,result,hashes


def explicit_rows(iof, il, nr):
    """Decode the existing explicit rows; never infer an implicit list."""
    need(len(iof)==94+6*nr and len(il)>=94, "wrong stock IOF RD domain/payload")
    owner_kind=bytearray(nr)
    spans=Counter()
    actual={}
    cursor=94
    for owner,(off,mode) in enumerate(iter_unpack("<IH",memoryview(iof)[94:])):
        if not off:
            need(mode&0x8000, "zero pointer without observed implicit mode")
            continue
        need(off==cursor and 2<=mode<0x8000, "explicit span or mode outside observed profile")
        owner_kind[owner]=1
        spans[owner]=mode
        for _ in range(mode):
            target,head=unpack_from("<II",il,cursor)
            need(target<nr and target!=owner, "invalid explicit target")
            pair=owner*nr+target
            need(pair not in actual, "duplicate directed target")
            end=il.index(0,cursor+11)
            need(0<end-(cursor+11)<=45, "unexpected explicit label extent")
            actual[pair]=head
            cursor=end+1
    need(cursor==len(il), "trailing unreferenced IL bytes")
    return owner_kind,spans,actual


def parcel_incidence(raw,nr,stock,numeric_rd):
    section=[unpack_from("<HH",raw,4*k) for k in range(11)]
    off,ns=zip(*section)
    need(off[0]==46 and list(off)==sorted(off) and off[-1]<=len(raw)
         and len(raw)==off[10]+unpack_from("<H",raw,44)[0], "invalid parcel offsets")
    need(ns[0]==ns[4] and off[5]-off[4]==10*ns[4] and off[6]-off[5]==14*ns[5],
         "S4/S5 stride")
    # Continuation halves are not physical heads or standalone coordinates.
    heads={}
    j=0
    while j<ns[4]:
        degree=raw[off[4]+10*j]&15
        need(1<=degree<=8 and j<WIDTH, "S4 degree or index outside checked profile")
        heads[j]=degree
        j+=1+(degree>=5)
    need(j==ns[4], "orphan S4 continuation")
    edges={}
    labels=defaultdict(lambda:defaultdict(set))
    local=defaultdict(lambda:defaultdict(set))
    s7=defaultdict(lambda:defaultdict(set))
    numeric_here=defaultdict(set)
    for section,stride in [(7,7),(8,11),(9,13)]:
        p,k=off[section],ns[section]
        bound=off[section+1]
        need(bound-p==stride*k, "S7/S8/S9 stride")
        while p<bound:
            edge,_,road=unpack_from("<HBI",raw,p)
            need(0<=road<nr and 0<=edge<ns[5], "address association outside its domain")
            if edge not in edges:
                start=off[5]+14*edge
                flags,=unpack_from("<H",raw,start)
                a,b=unpack_from("<HH",raw,start+6)
                slots=tuple(x for m,x in ((0x1000,a),(0x2000,b)) if not flags&m)
                need(all(x in heads for x in slots), "labeled edge endpoint not an S4 head")
                edges[edge]=slots,bool(flags&0x3000)
            slots,foreign=edges[edge]
            if section!=7:
                numeric_rd[road]=1
            for h in slots:
                labels[h][road].add(edge)
                if not foreign:
                    local[h][road].add(edge)
                if section==7:
                    s7[h][road].add(edge)
                else:
                    numeric_here[h].add(road)
            p+=stride
    xy=stock.xy_runs(raw[off[0]:off[1]],ns[0],False) if labels else ()
    return labels,local,s7,numeric_here,heads,xy


def rd_box(rd,r):
    x,y,dx,dy=unpack_from("<iiii",rd,94+60*r+8)
    return min(x,x+dx),min(y,y+dy),max(x,x+dx),max(y,y+dy)


def rd_city(rd,r):
    return unpack_from("<I",rd,94+60*r)[0]


def rd_name(rd,r):
    at=94+60*r+24
    return rd[at:at+36].split(b'\0',1)[0]


def pair_incidence(a,b):
    return bool(a and b and len(a|b)>1)


def observe(first, k, v):
    if k in first:
        first[k]=-1  # A second *physical* head, not a second occurrence at this head.
    else:
        first[k]=v


def stock_unique(rd, io, il, mp0, stock):
    nr,=unpack_from("<I",rd,86)
    need(len(rd)==94+60*nr, "unexpected stock RD extent")
    explicit,spans,actual=explicit_rows(io,il,nr)
    first={}
    checked=set(actual.values())
    known_heads=set()
    numeric_rd=bytearray(nr)
    observed=Counter()
    for parcel,raw in stock.parcels(mp0):
        all_labels,local,s7,numeric_here,heads,xy=parcel_incidence(raw,nr,stock,numeric_rd)
        for h in heads:
            key=(parcel<<12)|h
            if key in checked:
                known_heads.add(key)
        for h,arms in all_labels.items():
            if not any(explicit[x] for x in arms):
                continue
            key=(parcel<<12)|h
            for a,b in combinations(sorted(arms),2):
                if not (explicit[a] or explicit[b]) or not pair_incidence(arms[a],arms[b]):
                    continue
                observed["head_pair_observations_at_explicit_owner"]+=1
                ua,ub=local.get(h,{}).get(a,set()),local.get(h,{}).get(b,set())
                sa,sb=s7.get(h,{}).get(a,set()),s7.get(h,{}).get(b,set())
                flags=(1 if pair_incidence(ua,ub) else 0)
                if rd_city(rd,a)==rd_city(rd,b) and rd_name(rd,a)!=rd_name(rd,b):
                    flags|=2
                if in_box(xy[h],rd_box(rd,a)) and in_box(xy[h],rd_box(rd,b)):
                    flags|=4
                if pair_incidence(sa,sb):
                    flags|=8
                if a not in numeric_here[h] and b not in numeric_here[h]:
                    flags|=16
                value=(key<<5)|flags
                if explicit[a]:
                    observe(first,a*nr+b,value)
                if explicit[b]:
                    observe(first,b*nr+a,value)
    need(known_heads==checked,"stock IL target was not a physical S4 head")
    counts=defaultdict(Counter)
    examples={}
    for who,v in first.items():
        if v<0:
            observed["directed_pairs_with_multiple_exact_heads"]+=1
            continue
        o,t=divmod(who,nr)
        key,flags=divmod(v,32)
        actual_key=actual.get(who)
        status=("omitted_anywhere_in_owner_explicit_list" if actual_key is None else
                "listed_at_exact_head" if key==actual_key else "listed_elsewhere")
        categories=["all_unique_S7_S8_S9_exact_local_heads"]
        if flags&7==7:
            categories+=["same_city_distinct_label_both_RD_boxes_two_nonboundary_arms"]
            if flags&8:
                categories+=["same_strict_scope_with_bilateral_S7_support"]
                if flags&16:
                    categories+=["strict_bilateral_S7_no_numeric_association_at_that_head"]
                    if not (numeric_rd[o] or numeric_rd[t]):
                        categories+=["strict_bilateral_S7_neither_RD_numeric_anywhere"]
        for category in categories:
            counts[category][status]+=1
            if status=="omitted_anywhere_in_owner_explicit_list":
                example=(o,t,key,spans[o])
                if category not in examples or example<examples[category]:
                    examples[category]=example
    return dict(stock_RD_rows=nr, stock_RD_with_S8_or_S9=sum(numeric_rd), explicit_owners=len(spans), explicit_records=len(actual),
                checked_IL_S4_heads=len(checked), scan=dict(observed),
                unique_directed_by_scope={k:dict(v) for k,v in counts.items()},
                omitted_controls={k:dict(owner_rd=x[0],target_rd=x[1],packed_s4=x[2],
                                         owner_explicit_count=x[3])
                                  for k,x in examples.items()})


def run(iso, base):
    base=base.resolve()
    sys.path.insert(0,str(base/"research/omega-native-open-blocker-001/map_factory_001"))
    sys.path.insert(0,str(base/"research/omega-writer-convergence/autonomous/modules"))
    import s5_endpoint_audit as stock
    from ncdr_mac.zip1 import read_index,iter_decoded_blocks
    tag, iso_sha, r, hashes=stock_files(iso,stock)
    def logical(packed):
        st=BytesIO(packed)
        ix=read_index(st,max_file_bytes=256<<20)
        return b"".join(b for _,b in iter_decoded_blocks(st,ix,page_profile="native_equal_size_stored"))
    result=stock_unique(r["RD"],logical(r["IOF"]),logical(r["IL"]),r["MP0"],stock)
    return dict(schema="map-factory-003-original-il-unique-head-v1", disc=tag,
                read_only=True, native_executed=False, maps_written=False,
                iso_sha256=iso_sha, stock_member_sha256=hashes, **result)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso",type=Path)
    p.add_argument("checkout",type=Path)
    a=p.parse_args()
    try:
        print(json.dumps(run(a.iso,a.checkout),indent=2,sort_keys=True))
    except (ValueError,OSError,LookupError,TypeError) as exc:
        p.exit(2,f"BLOCKED: {exc}\n")


if __name__=="__main__":
    main()
