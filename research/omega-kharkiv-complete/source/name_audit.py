"""Aggregate source highway name audit; no geometry, filtering, or native compatibility claim."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("repo",type=Path)
p.add_argument("source",type=Path)
p.add_argument("--profile",choices=("uk","ascii"),default="uk")
a=p.parse_args()
sys.path.insert(0,str(a.repo/"evidence/omega-atlas/factory"))
from atlas_region import label
src=a.source.read_bytes()
if b"<!DOCTYPE" in src.upper():
    raise ValueError("DTD not supported")
by_class=defaultdict(Counter)
for way in ET.fromstring(src).findall("way"):
    tags={t.get("k"):t.get("v") for t in way.findall("tag")}
    if not tags.get("highway"):continue
    by_class[tags["highway"]][tags.get("name")]+=1

def audit(counts):
    rows=Counter()
    keys=defaultdict(set)
    for name,n in counts.items():
        if not name:
            rows["unnamed_ways"]+=n
            continue
        rows["named_ways"]+=n
        rows["distinct_source_names"]+=1
        try:
            key=label(name,a.profile)
        except ValueError as e:
            msg=str(e)
            kind=("unsupported_alphabet" if msg.startswith("unsupported alphabet:")
                  else "unsupported_character" if msg.startswith("unsupported character:")
                  else "long_key" if msg.startswith("invalid or long label: ") and len(msg.removeprefix("invalid or long label: "))>35
                  else "invalid_key")
            rows[kind+"_names"]+=1
            rows[kind+"_ways"]+=n
        else:
            keys[key].add(name)
    collide=[ns for ns in keys.values() if len(ns)>1]
    return dict(rows,distinct_keys=len(keys),collision_keys=len(collide),collision_source_names=sum(map(len,collide)),
                collision_ways=sum(counts[name] for ns in collide for name in ns))

total=Counter()
for c in by_class.values():total.update(c)
print(json.dumps(dict(source_sha256=hashlib.sha256(src).hexdigest(),profile=a.profile,scope="all highway ways in supplied XML, not retained compiler scope",overall=audit(total),by_highway={k:audit(v) for k,v in by_class.items()}),indent=2,sort_keys=True))
