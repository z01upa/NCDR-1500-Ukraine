"""Compare only pinned canonical and envelope H22 source entities. No raw IDs emitted."""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json
import xml.etree.ElementTree as ET

CANONICAL = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
ALTERNATE = "98a4281cff8fd9785910b580792c10fb77d3a5eb4cf50a6b46815d2450bd61d3"

def scan(path, pin):
    with path.open("rb") as f:
        from hashlib import file_digest
        if file_digest(f,"sha256").hexdigest()!=pin:
            raise ValueError("wrong reviewed source revision")
    xs=iter(ET.iterparse(path,events=("start","end")))
    _,root=next(xs)
    if root.tag!="osm":
        raise ValueError("not OSM input")
    out={}
    for event,x in xs:
        if event=="end" and x.tag in ("node","way","relation"):
            x.tail=None
            key=(x.tag,x.get("id"))
            if key in out:
                raise ValueError("repeated OSM entity")
            highway=next((t.get("v") for t in x.findall("tag") if t.get("k")=="highway"),None)
            out[key]=(sha256(ET.tostring(x,encoding="utf-8")).digest(),highway)
            root.remove(x)
    return out

def summary(a,b):
    shared=a.keys()&b.keys()
    def roles(ks, entries):
        return dict(Counter(k[0]+(":"+entries[k][1] if entries[k][1] else "") for k in ks))
    return {"canonical_sha256":CANONICAL,"alternate_sha256":ALTERNATE,
            "shared_entities":len(shared),
            "changed_shared":dict(Counter(k[0] for k in shared if a[k]!=b[k])),
            "canonical_only":roles(a.keys()-b.keys(),a),"alternate_only":roles(b.keys()-a.keys(),b),
            "scope":"SOURCE_ENTITY_SERIALIZATION_NOT_NAVIGATION_COVERAGE","release":"NO_GO"}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("canonical",type=Path)
    p.add_argument("alternate",type=Path)
    args=p.parse_args()
    print(json.dumps(summary(scan(args.canonical,CANONICAL),scan(args.alternate,ALTERNATE)),
                     sort_keys=True,indent=2))
