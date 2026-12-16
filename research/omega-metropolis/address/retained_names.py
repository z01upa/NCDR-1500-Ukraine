"""Fail-closed address key preflight for a hash-pinned retained-geometry report."""
import argparse
from collections import Counter,defaultdict
import hashlib,json,sys
from pathlib import Path
from xml.etree import ElementTree as ET

def unique(items):
    d={}
    for k,v in items:
        if k in d: raise ValueError("duplicate JSON key")
        d[k]=v
    return d

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def preflight(xml, report, approved, label, validate, profile):
    if b'<!DOCTYPE' in xml.upper() or b'<!ENTITY' in xml.upper():
        raise ValueError("unsafe XML declaration")
    report=report.get('source', report)
    if report['source_sha256']!=digest(xml):
        raise ValueError("source revision does not match report")
    names={}
    for w in ET.fromstring(xml).findall("way"):
        i=int(w.attrib["id"])
        if i in names: raise ValueError("duplicate way id")
        name=w.find("tag[@k='name']")
        names[i]=([int(n.attrib["ref"]) for n in w.findall("nd")],name.attrib["v"] if name is not None else None)
    count=Counter()
    seen=set()
    for w,i,u,v in report['retained_way_segment_node_ids']:
        refs,name=names[w]
        if i<0 or i+1>=len(refs) or sorted(refs[i:i+2])!=sorted((u,v)) or (w,i) in seen:
            raise ValueError("retained geometry mismatch")
        seen.add((w,i))
        if name:count[name]+=1
    if not isinstance(approved,dict) or set(approved)-set(count):
        raise ValueError("override is not an exact retained source name")
    keys=defaultdict(set)
    unsupported=0
    for n in sorted(count):
        if n in approved:
            key=validate(approved[n])
        else:
            try:key=label(n,profile)
            except ValueError:
                unsupported+=count[n]
                continue
        keys[key].add(n)
    collisions=[v for v in keys.values() if len(v)>1]
    return dict(source_sha256=digest(xml),status="BLOCKED" if unsupported or collisions else "KEYS_UNIQUE_NOT_NATIVE_PROOF",
                retained_segments=len(seen),named_segments=sum(count.values()),unsupported_segments=unsupported,
                collision_keys=len(collisions),collision_name_count=sum(map(len,collisions)),
                collision_segments=sum(count[x] for group in collisions for x in group),reviewed_overrides=len(approved))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path)
    p.add_argument("xml",type=Path)
    p.add_argument("report",type=Path)
    p.add_argument("--profile",choices=("uk","ascii"),default="uk")
    p.add_argument("--approved-overrides",type=Path)
    p.add_argument("--approved-overrides-sha256")
    a=p.parse_args()
    sys.path.insert(0,str(a.root/"evidence/omega-atlas/factory"))
    from atlas_region import label,validate
    if bool(a.approved_overrides)!=bool(a.approved_overrides_sha256):
        p.error("reviewed override file and its pinned digest are required together")
    overrides={}
    if a.approved_overrides:
        raw=a.approved_overrides.read_bytes()
        if digest(raw)!=a.approved_overrides_sha256:p.error("reviewed override digest mismatch")
        overrides=json.loads(raw,object_pairs_hook=unique)
    raw_report=a.report.read_bytes()
    result=preflight(a.xml.read_bytes(),json.loads(raw_report,object_pairs_hook=unique),overrides,label,validate,a.profile)
    print(json.dumps(dict(result,report_sha256=digest(raw_report),override_sha256=a.approved_overrides_sha256),sort_keys=True,indent=2))
    return 2 if result["status"]=="BLOCKED" else 0

if __name__=="__main__":
    sys.exit(main())
