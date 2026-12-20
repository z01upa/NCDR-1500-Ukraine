#!/usr/bin/env python3
"""Read original data, not infer arrival words from PDX coordinates."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
from pathlib import Path
from struct import Struct
import subprocess

from author_address_index_011 import BASE, TREE, canonical, loaded, need, pretty

READER = "omega_absolute_007/address-navigation/pdx_road_reference_mf7.py"
READER_PIN = "08cbcbcf3dcec86127d821debc89d1ce82d409e19c4d8f3cd8b593b3fe028487"
TAIL = Struct(">iiIII")


def scope_rows(categories):
    for c in categories:
        for stream,rows in (("primary",c.primary),
                            ("secondary",(r for _,a in c.secondary for r in a))):
            for r in rows:
                x,y,k,u,v=TAIL.unpack_from(r.wire,len(r.wire)-TAIL.size)
                need((x,y)==(r.x,r.y) and 1<=u<=7 and 1<=v<=3, "original PDX tail shape changed")
                # No coordinate, name, raw row or physical key ends in the public proof.
                base = (x,y,k)
                desc = r.wire[:-8]
                yield stream,c.code,r.city,base,desc,(u,v)


def groups(categories,graph):
    by_page=defaultdict(list)
    total=Counter()
    for stream,cat,cty,base,desc,value in scope_rows(categories):
        p,k=divmod(base[2],4096)
        total[stream+"_rows"]+=1
        if p>=len(graph.refs):
            total["unresolved_reference"]+=1
            continue
        by_page[p].append((k,stream,cat,cty,base,desc,value))
    for p,rows in sorted(by_page.items()):
        _,_,count=graph.sub(p)
        for r in rows:
            if r[0]>=count:
                total["unresolved_reference"]+=1
                continue
            total["rows_with_checked_exact_physical_s5"]+=1
            yield r[1:]
    yield dict(total)


def summarize(categories,graph):
    counters = defaultdict(Counter)
    indices = {k:defaultdict(set) for k in ("geometry","geometry_cty_class","exact_other_row_bytes_and_class")}
    masks = defaultdict(set)
    stats={}
    for r in groups(categories,graph):
        if isinstance(r,dict):
            stats=r
            continue
        stream,cat,cty,base,body,values=r
        keys=(base,(*base,cat,cty),(cat,body))
        for (k,index),key in zip(indices.items(),keys,strict=True):
            index[key].add(values)
        masks[base].add((stream,values))
    all_other = {k:defaultdict(set) for k,v in indices["exact_other_row_bytes_and_class"].items() if len(v)>1}
    if all_other:
        for stream,cat,_,_,raw,values in scope_rows(categories):
            k=(cat,raw)
            if k in all_other:
                all_other[k][stream].add(values)
    for k,index in indices.items():
        dig = hashlib.sha256()
        c = counters[k]
        c["identical_inputs_keys"]=len(index)
        selected = {key:v for key,v in index.items() if len(v)>1}
        if k == "exact_other_row_bytes_and_class":
            order=lambda pair:(pair[0][0],hashlib.sha256(pair[0][1]).hexdigest())
        else:
            order=lambda pair:pair[0]
        for key,value in sorted(selected.items(),key=order):
            c["different_selector_pair_on_identical_input"]+=1
            c["different_word_4"]+=len({u for u,v in value})>1
            c["different_word_5"]+=len({v for u,v in value})>1
            c["three_or_more_selector_pairs"]+=len(value)>=3
            # Include the private input key only under one aggregate digest;
            # do not expose hashes of reconstructable individual address names.
            if k == "exact_other_row_bytes_and_class":
                hit=all_other[key]
                c["collision_within_primary"]+=len(hit["primary"])>1
                c["collision_within_secondary"]+=len(hit["secondary"])>1
                c["only_cross_catalogue"]+=all(len(i)<=1 for i in hit.values())
                # Byte comparisons have already completed; hash only for aggregate receipt.
                row=(key[0],hashlib.sha256(key[1]).hexdigest())
            else:
                row=key
            dig.update(canonical([row,sorted(value)])+b"\n")
            if k=="geometry":
                ss=masks[key]
                c["collision_within_primary"]+=len({v for q,v in ss if q=="primary"})>1
                c["collision_within_secondary"]+=len({v for q,v in ss if q=="secondary"})>1
        c["conflicting_groups_digest"]=dig.hexdigest()
    return {"rows": stats, "grouped_function_tests":{k:dict(v) for k,v in counters.items()}}


def experiment(repo, original):
    need(subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                 text=True,timeout=20).strip()==BASE,
         "expected exact OMEGA 010 checkout")
    reader=loaded(repo/TREE/READER,"omega011_reference_pdx_graph",READER_PIN)
    all_={}
    for item in original:
        code, sep, file = item.partition("=")
        need(sep and code in reader.CODES and code not in all_, "each original needs unique tracked edition")
        cats,graph,pins=reader.load_one(repo,Path(file),code,reader.s5helpers(repo))
        all_[code]={"source":pins}|summarize(cats,graph)
    need(all_,"no exact original supplied")
    return {"schema":"omega011-pdx-exact-key-selector-collisions-v1",
            "base":BASE,"release":"NO_GO","originals":all_,"native_provider_executed":False,
            "author_pdx_emitted":False,"scope":"read-only; grouped by exact physical S5 and E5 point, not proximity"}


if __name__=="__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--original",action="append",required=True)
    a=p.parse_args()
    try:
        print(pretty(experiment(a.repo,a.original)).decode("ascii"),end="")
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as e:
        p.exit(2,"PDX011 rejected: "+str(e)+"\n")
