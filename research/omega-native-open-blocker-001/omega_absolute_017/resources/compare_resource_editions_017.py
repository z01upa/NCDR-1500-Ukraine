#!/usr/bin/env python3
"""Read two actual resource trees; prove typed remapping, not OEM compatibility."""
import argparse
from pathlib import Path
import struct
import sys
import zlib

import pack_read_017 as rd


def must_refuse(fn):
    try:
        fn()
    except ValueError as e:
        rd.need("edition" in str(e),"negative reached other boundary: "+str(e))
        return True
    raise ValueError("foreign edition was accepted")


def normalized(r):
    """Map wire-projected keys back through typed, owner-specific provenance."""
    edges=r["edges"]; heads=r["heads"]
    poi={}
    for code,c in r["pdx"]["categories"].items():
        def wire(deck):
            return [(row[:8],edges[row[8]]["edge"],edges[row[8]]["part"],
                     [(e["typed_xyz"],e["foreign"]) for e in edges[row[8]]["ends"]],
                     row[9:11]) for _,group in deck for row in group]
        poi[code]=wire(c[4]),wire(c[5])
    corners={k:[(t,heads[head]["node"],heads[head]["xyz"],label.decode("ascii"))
                for t,head,label in seq] for k,seq in r["corners"].items()}
    addrs=sorted((x["edge"],x["part"],x["rd"],x["number"],x["side"],x["xy"],x["offset"])
                 for x in r["s8"].values())
    return {"names":r["street_names"],"cities":r["cities"],"pdx":poi,"corners":corners,"s8":addrs}


def compare(roads_a,pack_a,roads_b,pack_b):
    a,b=(rd.read_pack(road,pkg) for road,pkg in ((roads_a,pack_a),(roads_b,pack_b)))
    ea,eb=a["edition_sha256"],b["edition_sha256"]
    need=rd.need
    need(ea!=eb and a["revision_sha256"]!=b["revision_sha256"] and a["common_prefix"]!=b["common_prefix"],
         "independent physical permutations must use distinct held editions")
    old,new=normalized(a),normalized(b)
    need(old==new,"logical resource associations were not restored under physical reorder")
    ekey=lambda x:{(v["part"],v["edge"]):k for k,v in x["edges"].items()}
    ak,bk=ekey(a),ekey(b)
    need(ak.keys()==bk.keys(),"different named logical graph")
    moves=sum(v!=bk[k] for k,v in ak.items())
    need(moves>0,"negative needs genuine physical relinking")
    invalid={
        "A_graph_B_pack_refused":must_refuse(lambda:rd.read_pack(roads_a,pack_b)),
        "B_graph_A_pack_refused":must_refuse(lambda:rd.read_pack(roads_b,pack_a)),
        "same_graph_foreign_full_ID_refused":must_refuse(lambda:rd.read_pack(roads_a,pack_a,expected_edition=eb)),
    }
    nd=rd.encode(old)
    return {"schema":"omega017-actual-resource-layout-comparison-v1","status":"BLOCKER 001 / NO_GO",
            "physical_editions":[ea,eb],"actual_physical_keys_moved":moves,"s5_keys_compared":len(ak),
            "semantic_sha256":rd.sha(nd),"eight_directed_IL_rows_preserved":sum(map(len,old["corners"].values()))==8,
            "same_s8_site_count":len(old["s8"]),"pdx_primary_secondary_rows":a["pdx"]["rows"],
            "common_roles_per_pack":sorted(rd.FILES),"logical_content_identical_after_typed_relink":True,
            "negative_controls":invalid,"live_oem_acceptance":False,"iso_created":False,"accepted_gates":[]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("road-a","pack-a","road-b","pack-b"):
        p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    try:
        proof=compare(a.road_a,a.pack_a,a.road_b,a.pack_b)
    except (ValueError,KeyError,TypeError,OSError,struct.error,zlib.error) as e:
        p.exit(2,"edition comparison held: "+str(e)+"\n")
    sys.stdout.buffer.write(rd.encode(proof))


if __name__=="__main__":
    main()
