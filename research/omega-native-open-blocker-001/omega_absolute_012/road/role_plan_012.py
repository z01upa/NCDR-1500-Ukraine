#!/usr/bin/env python3
"""Read an edition-bound private S4/S5 observation file. Never a route provider."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import re

from typed_incidence_012 import (HOLD, LOOKUP_HEAD, LOOKUP_SLOT, PLAN_MAGIC, REL,
                                 need, stable_stat)


def lookup(path, expected_mp0, expected_plan, parcel, head):
    vals=(expected_mp0,expected_plan)
    need(all(re.fullmatch(r"[a-f0-9]{64}",x) for x in vals),"incorrect pin format")
    need(0<=parcel<=65535 and 0<=head<=65535, "requested key outside plan format")
    before=stable_stat(path)
    need(before[2]<32<<20,"role plan larger than this interface")
    raw=path.read_bytes()
    need(stable_stat(path)==before and sha256(raw).hexdigest()==expected_plan,
         "role plan differs from supplied receipt")
    magic=PLAN_MAGIC+bytes.fromhex(expected_mp0)
    need(raw.startswith(magic),"physical keys belong to a different exact MP0")
    pos=len(magic)
    previous=(-1,-1)
    found=None
    while pos<len(raw):
        need(len(raw)-pos>=LOOKUP_HEAD.size, "truncated role-plan head")
        p,h,n,flag=LOOKUP_HEAD.unpack_from(raw,pos)
        pos+=LOOKUP_HEAD.size
        need((p,h)>previous and 1<=n<=8 and flag<4 and
             n*LOOKUP_SLOT.size<=len(raw)-pos,"wrong protected order or role extent")
        arms=[]
        for slot in range(n):
            e,side,reason=LOOKUP_SLOT.unpack_from(raw,pos)
            pos+=LOOKUP_SLOT.size
            need(side<2 and reason in REL.values(),"bad role disposition")
            arms.append((e,side,reason))
        need(all(why==0 for _,_,why in arms) or flag&1, "unresolved arm is not quarantined")
        if (p,h)==(parcel,head):
            # A whole parcel uncovered by this proof cannot become globally
            # coherent because one requested local key happens to be canonical.
            found=(flag,arms)
        previous=(p,h)
    need(found is not None,"head absent from exact private observation plan")
    flag,arms=found
    held=bool(flag)
    return {"schema":"omega012-original-role-lookup-v1","graph_sha256":expected_mp0,
            "head_fingerprint_sha256":sha256(f"{parcel}:{head}".encode()).hexdigest(),
            "canonical_physical_roles":None if held else
                [{"slot":i,"edge":e,"side":s} for i,(e,s,why) in enumerate(arms)],
            "ordered_head_or_edition_page_held":held,
            "route_or_directions_not_observed":True,"release":HOLD}


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("--plan",type=Path,required=True)
    p.add_argument("--mp0-sha256",required=True)
    p.add_argument("--plan-sha256",required=True)
    p.add_argument("--parcel",type=int,required=True)
    p.add_argument("--head",type=int,required=True)
    a=p.parse_args()
    try:
        r=lookup(a.plan,a.mp0_sha256,a.plan_sha256,a.parcel,a.head)
        print(json.dumps(r,sort_keys=True,separators=(",",":")))
        if r["ordered_head_or_edition_page_held"]:
            p.exit(3,"No ordered-role handoff for unresolved input.\n")
    except (ValueError,OSError) as e:
        p.exit(2,f"Role lookup refused: {e}\n")

