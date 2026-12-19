"""Prepare a pinned, detached civil OSM XML smoke-test source (not a navigation release)."""
import argparse
from decimal import Decimal, InvalidOperation
import hashlib
import io
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET


def sha(b):
    return hashlib.sha256(b).hexdigest()


def e7(s):
    d=Decimal(s)*10**7
    if not d.is_finite() or d!=d.to_integral_value():
        raise ValueError("bounds need a finite E7 decimal")
    return int(d)


def project(raw, expected_sha, region, bbox):
    if sha(raw)!=expected_sha:
        raise ValueError("source SHA-256 mismatch")
    if not re.fullmatch(r"UA-[A-Z0-9-]{3,65}",region):
        raise ValueError("bad local profile name")
    x1,y1,x2,y2=bbox
    if not (-1800000000<=x1<x2<=1800000000 and -900000000<=y1<y2<=900000000):
        raise ValueError("invalid requested bounds")
    if re.search(br"<!\s*(DOCTYPE|ENTITY)\b",raw,re.IGNORECASE):
        raise ValueError("DTD not allowed")
    root=ET.parse(io.BytesIO(raw)).getroot()
    if root.tag!="osm" or root.get("version")!="0.6":
        raise ValueError("input must be OSM 0.6 XML")
    b=root.findall("bounds")
    got=[e7(b[0].attrib[k]) for k in ("minlon","minlat","maxlon","maxlat")] if len(b)==1 else []
    if got!=bbox:
        raise ValueError("actual API bounds disagree")
    for e in root.iter():
        for k in ("user","uid","changeset"):
            e.attrib.pop(k,None)
    clean=ET.tostring(root,encoding="utf-8",xml_declaration=True)
    config=dict(bbox_e7=bbox,parcel_budget=800,pdx=None,profile="osm-straight-mp0-detached",
                region=region,schema="omega006-lab-region-config-v1",
                source_sha256=sha(clean))
    receipt={"raw_sha256":expected_sha,"raw_bytes":len(raw),"projected_sha256":sha(clean),
             "projected_bytes":len(clean),"bbox_e7":bbox,
             "osm_objects":{k:len(root.findall(k)) for k in ("node","way","relation")},
             "scope":"civil source smoke test; not complete region, not native navigation"}
    return clean,config,receipt


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",required=True,type=Path)
    p.add_argument("--sha256",required=True)
    p.add_argument("--region",required=True)
    p.add_argument("--bbox-e7",nargs=4,type=int,required=True)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    try: data,config,receipt=project(a.source.read_bytes(),a.sha256,a.region,a.bbox_e7)
    except (ValueError, KeyError, InvalidOperation, ET.ParseError) as e: p.error(str(e))
    a.output.mkdir(exist_ok=False)
    (a.output/"source.osm").write_bytes(data)
    (a.output/"config.json").write_text(json.dumps(config,indent=2,sort_keys=True)+"\n")
    print(json.dumps(receipt,indent=2,sort_keys=True))
