"""Memory-bounded PBF road extraction by sparse node IDs; disk-backed location index.

Includes whole node chains of selected highway ways. No relations or municipal
boundary claims. The downstream compiler still refuses unsupported edges.
"""
import argparse
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import re
import tempfile
import xml.etree.ElementTree as ET

from osm_profile_007 import e7


def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def regions(path):
    v=json.loads(path.read_text())["extracts"]
    out={}
    for row in v:
        key=row["output"].removesuffix(".pbf")
        if not re.fullmatch("[a-z0-9-]+",key) or key in out:
            raise ValueError("bad region name")
        a,b,c,d=map(lambda x:e7(str(x)),row["bbox"])
        if not (-1800000000<=a<c<=1800000000 and -900000000<=b<d<=900000000):
            raise ValueError("invalid extract bbox")
        out[key]=(a,b,c,d)
    if not 1<=len(out)<=3: raise ValueError("one to three bounded regions are required")
    return out


def fmt(q):
    return f"{'-' if q<0 else ''}{abs(q)//10**7}.{abs(q)%10**7:07d}"


def owner(x,y,boxes):
    return [name for name,(a,b,c,d) in boxes.items() if a<=x<=c and b<=y<=d]


def bits(members, starts):
    mask=0
    for n in members:
        mask |= starts.get(n,0)
    return mask


def run(source, expected, boxes, output):
    import osmium
    if digest(source)!=expected: raise ValueError("wrong national PBF")
    names=tuple(boxes); bit={n:1<<i for i,n in enumerate(names)}
    refs={}
    ways={n:[] for n in names}
    examined=0
    with tempfile.TemporaryDirectory(prefix="road-location-index-",dir=output.parent) as idx:
        # libosmium indexes every source node on disk, and excludes non-road
        # items before passing objects to Python. Retain only selected ways.
        both=osmium.osm.NODE | osmium.osm.WAY
        proc=osmium.FileProcessor(source,both).with_locations("sparse_file_array,"+str(Path(idx)/"locations"))
        proc.with_filter(osmium.filter.EntityFilter(osmium.osm.WAY))
        proc.with_filter(osmium.filter.KeyFilter("highway"))
        for way in proc:
            examined+=1
            mask=0
            ids=[]
            for node in way.nodes:
                ids.append(node.ref)
                if node.location.valid():
                    mask |= sum(bit[n] for n in owner(node.location.x,node.location.y,boxes))
            if not mask: continue
            item=(way.id,way.version,tuple(ids),tuple(sorted((t.k,t.v) for t in way.tags)))
            for n in names:
                if mask&bit[n]:
                    ways[n].append(item)
                    if len(ways[n])>120000: raise ValueError("selected way limit")
            for n in ids:
                refs[n]=refs.get(n,0)|mask
            if len(refs)>800000: raise ValueError("reference limit")
        del proc
    roots={}
    for n in names:
        roots[n]=ET.Element("osm",{"version":"0.6","generator":"OMEGA-sparse-PBF-007",
                                  "attribution":"https://www.openstreetmap.org/copyright"})
        ET.SubElement(roots[n],"bounds",dict(zip(("minlon","minlat","maxlon","maxlat"),map(fmt,boxes[n]))))
    matched=set()
    for p in osmium.FileProcessor(source,osmium.osm.NODE).with_filter(osmium.filter.IdFilter(refs)):
        mask=refs.get(p.id,0)
        if not mask: continue
        if p.id in matched or not p.location.valid(): raise ValueError("unusable source node")
        matched.add(p.id)
        for n in names:
            if mask&bit[n]:
                ET.SubElement(roots[n],"node",dict(id=str(p.id),version=str(p.version),
                             lon=fmt(p.location.x),lat=fmt(p.location.y)))
        if len(matched)==len(refs): break
    if matched!=set(refs): raise ValueError("missing complete-way node dependency")
    output.mkdir(exist_ok=False)
    rows={}
    for n in names:
        for wid,ver,ids,tags in ways[n]:
            w=ET.SubElement(roots[n],"way",dict(id=str(wid),version=str(ver)))
            for rid in ids: ET.SubElement(w,"nd",{"ref":str(rid)})
            for key,val in tags: ET.SubElement(w,"tag",{"k":key,"v":val})
        p=output/(n+".roads.osm")
        ET.ElementTree(roots[n]).write(p,encoding="utf-8",xml_declaration=True)
        rows[n]={"sha256":digest(p),"bytes":p.stat().st_size,"roads":len(ways[n]),
                 "nodes":len(roots[n])-len(ways[n])-1,"bbox_e7":boxes[n]}
    return {"source_sha256":expected,"source_bytes":source.stat().st_size,
            "pyosmium":version("osmium"),"examined_highway_ways":examined,
            "matched_way_support_nodes":len(matched),"regions":rows,
            "scope":"road-only extracts, explicit bounding rectangles; no relations, no native route",
            "release":"NO_GO"}


if __name__=="__main__":
    a=argparse.ArgumentParser(description=__doc__)
    for k in ("source","regions","output"): a.add_argument("--"+k,type=Path,required=True)
    a.add_argument("--sha256",required=True)
    p=a.parse_args()
    print(json.dumps(run(p.source,p.sha256,regions(p.regions),p.output),indent=2,sort_keys=True))
