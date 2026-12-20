#!/usr/bin/env python3
"""Bounded H26 source-policy triage, not real navigation or new map output."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
from xml.etree import ElementTree as ET
import zipfile

from profile_019 import HOLD,digest,require

ARCHIVE="a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
OSM="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
CROSS="1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7"
H26="d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
LIMIT=8
NO=frozenset(("no_left_turn","no_right_turn","no_straight_on"))
ONLY=frozenset(("only_left_turn","only_right_turn","only_straight_on"))


def shape(tags,members):
    roles=[(t,r) for t,_,r in members]
    if not tags.get("type","").startswith("restriction") and not any(k.startswith("restriction") for k in tags):
        return None
    if any(t=="way" and r=="via" for t,r in roles):
        return "ordered-via-way"
    if (roles==[("way","from"),("node","via"),("way","to")]
        and set(tags)=={"type","restriction"} and tags["type"]=="restriction"):
        if tags["restriction"] in NO:
            return "point-prohibitory"
        if tags["restriction"] in ONLY:
            return "point-mandatory"
    return "other-or-scoped"


def pinned_records(source):
    """Read only relation candidates; no individual identities leave the process."""
    first=defaultdict(list)
    with source.open("DUAL-SOURCE.osm") as f:
        events=ET.iterparse(f,events=("start","end"))
        _,root=next(events)
        require(root.tag=="osm","bound XML root")
        for ev,e in events:
            if ev!="end" or e.tag not in ("node","way","relation"):
                continue
            if e.tag=="relation":
                pairs=[(t.attrib["k"],t.attrib["v"]) for t in e.findall("tag")]
                tags=dict(pairs)
                require(len(tags)==len(pairs),"duplicate source tag")
                members=[(t.attrib["type"],int(t.attrib["ref"]),t.attrib["role"]) for t in e.findall("member")]
                k=shape(tags,members)
                if k and len(first[k])<LIMIT:
                    first[k].append(members)
            root.remove(e)
    return first


def classify_candidates(sample, rows):
    wanted=set()
    for k,ms in sample.items():
        if k.startswith("point-"):
            for (_,a,_),(_,v,_),(_,b,_) in ms:
                wanted.update(((a,v),(b,v)))
    keys=defaultdict(list)
    for way,occ,a,b,d,ha,hb,copies in rows:
        if (way,a) in wanted:
            keys[way,a].append((occ,0,tuple(tuple(c) for c in copies)))
        if (way,b) in wanted:
            keys[way,b].append((occ,1,tuple(tuple(c) for c in copies)))
    results={}
    for k,ms in sorted(sample.items()):
        reason=Counter()
        for m in ms:
            if k.startswith("point-"):
                (_,a,_),(_,v,_),(_,b,_)=m
                u,w=keys.get((a,v),()),keys.get((b,v),())
                if not u or not w:
                    reason["missing-crosswalk-incident-way"]+=1
                elif len(u)!=1 or len(w)!=1:
                    reason["ambiguous-exact-incident-arms"]+=1
                elif a==b:
                    reason["same-way-identity-needs-direction-proof"]+=1
                elif not u[0][2] or not w[0][2]:
                    reason["missing-physical-occurrence-proof"]+=1
                else:
                    reason["unique-incidence-candidate-only"]+=1
            else:
                reason["native-projection-contract-not-established"]+=1
        results[k]={"sampled":len(ms),"status_counts":dict(reason)}
    return results


def audit(archive):
    require(archive.is_file() and not archive.is_symlink(),"provide exact held H26 archive")
    with archive.open("rb") as f:
        require(hashlib.file_digest(f,"sha256").hexdigest()==ARCHIVE,"foreign archive")
    with zipfile.ZipFile(archive) as z:
        with z.open("DUAL-SOURCE.osm") as f:
            require(hashlib.file_digest(f,"sha256").hexdigest()==OSM,"wrong exact historical XML")
        raw=z.read("FINAL-CROSSWALK.private.json")
        require(digest(raw)==CROSS,"wrong exact physical reference certificate")
        v=json.loads(raw)
        require(v["summary"]["source_sha256"]==OSM and
                len(v["records"])==v["summary"]["logical_edges"]==114653,"wrong historical graph")
        r=classify_candidates(pinned_records(z),v["records"])
    return dict(schema="omega019-h26-policy-qualification-sample-v1",status=HOLD,
                sample_selection="first in immutable XML order, at most 8 per admitted shape; not exhaustive",
                archive_sha256=ARCHIVE, source_sha256=OSM, crosswalk_sha256=CROSS,
                frozen_predecessor_MP0_sha256=H26,groups=r,
                current_rules_verified=False, road_access_for_real_routes_verified=False,
                native_codec_projection=False, real_data_emitted=False, real_MP0_created=False,
                evidence_required=["current scoped OSM/authority restriction and access proofs",
                 "full ordered from/via/to occurrence, independently matched to exact typed owner and split segment",
                 "proved ordinary encoding of every relevant vehicle/exemption/time/via-way policy, no permissive default",
                 "per-edition readback and separate physical acceptance"])


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive",type=Path)
    a=p.parse_args()
    try:
        print(json.dumps(audit(a.archive),sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile,ET.ParseError) as e:
        p.exit(2,"H26 hold: "+str(e)+"\n")
