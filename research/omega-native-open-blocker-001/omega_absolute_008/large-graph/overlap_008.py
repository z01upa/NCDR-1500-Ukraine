#!/usr/bin/env python3
"""Read-only disproval of transferable physical S5 keys across valid capsules."""
from argparse import ArgumentParser
import json
from pathlib import Path

from large_mp0_008 import MANIFEST, context, load, read_one, need


def entries(c, path):
    from collections import defaultdict
    manifest = c.strict(c.ordinary(path/MANIFEST,64*1024))
    out = defaultdict(list)
    for name in sorted(manifest["artifacts"]):
        if not name.startswith("private/rows-"):
            continue
        rows = c.strict(c.ordinary(path/name,20*2**20,manifest["artifacts"][name]["sha256"]))
        for r in rows:
            out[r["way"],r["way_segment"]].append(r)
    return out


def compare(left,right):
    def signature(row):
        return (
            tuple(row["source_nodes"]),
            tuple(sorted(tuple(p) for p in row["xy"])),
            row["length_units"],
        )
    def physical(rows):
        return sorted((r["parcel"],r["s5"]) for r in rows)
    common=left.keys() & right.keys()
    different=exact=0
    for key in common:
        a,b=left[key],right[key]
        need(len({signature(r) for r in a+b})==1,"shared source identity has divergent metric geometry")
        if physical(a)!=physical(b):
            different+=1
        else:
            exact+=1
    return dict(common_source_occurrences=len(common),only_left=len(left)-len(common),only_right=len(right)-len(common),
                differing_physical_keys=different,numerically_coincident_physical_key_sets=exact,
                native_keys_reused=False, merged_mp0=False, route_claim=False)


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    for side in ("left","right"):
        for suffix in ("osm","config","capsule"):
            p.add_argument("--"+side+"-"+suffix,type=Path,required=True)
    a=p.parse_args()
    c,_=context(a.repo)
    both=[]
    for source,config,folder in [
         (a.left_osm,a.left_config,a.left_capsule),(a.right_osm,a.right_config,a.right_capsule)]:
        cfg,raw,meta=load(c,config,source)
        manifest,_,_,_=read_one(a.repo,c,cfg,raw,meta,folder)
        both.append((c.digest(manifest),entries(c,folder)))
    need(both[0][0]!=both[1][0],"two distinct capsules required")
    report=compare(both[0][1],both[1][1])
    print(json.dumps(dict(report,left_capsule_sha256=both[0][0],right_capsule_sha256=both[1][0],release="NO_GO"),
                     sort_keys=True,indent=2))


if __name__=="__main__":
    main()
