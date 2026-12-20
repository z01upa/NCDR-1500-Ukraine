"""Read-only civic/vehicle observations and private source-packet checks.
No new OEM permission, target file, real address export or release.
"""
from collections import Counter, defaultdict
from datetime import date
from fractions import Fraction
from hashlib import sha256
from io import BytesIO
import argparse
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

HOLD = "BLOCKER 001 / NO_GO"
HASH = re.compile(r"[0-9a-f]{64}\Z")
ROLES = ("MP0","RT","FEA","PDX","RD","CTY","RL","IOF","IL","CT","CL","ZONE.CFG")

def need(ok, msg):
    if not ok:
        raise ValueError(msg)

def hx(b):
    return sha256(b).hexdigest()

def canon(v):
    return (json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(",",":"))+"\n").encode()

def pairs(rows):
    d = {}
    for k,v in rows:
        need(k not in d,"duplicate JSON field")
        d[k]=v
    return d

def assess_snapshot(osm_bytes, *, expected_sha256, edition_sha256=None):
    """Diagnostic scanner. Explicit intersection by node ID, never nearest road/XY.
    Use the road importer as the full normalizer, not this narrower scanner.
    No street-level private records in the returned public receipt.
    """
    need(type(osm_bytes) is bytes and 0<len(osm_bytes)<=256*1024**2,"bounded XML bytes required")
    need(isinstance(expected_sha256,str) and HASH.fullmatch(expected_sha256) and hx(osm_bytes)==expected_sha256,"snapshot SHA mismatch")
    need(edition_sha256 is None or isinstance(edition_sha256,str) and HASH.fullmatch(edition_sha256),"bad MP0 digest")
    need(b"\0" not in osm_bytes and re.search(b"<!DOCTYPE|<!ENTITY",osm_bytes,re.I) is None,"plain UTF-8 XML only")
    counters=Counter()
    kinds=Counter()
    labels=Counter()
    addr_nodes=set()
    entrances=set()
    drives=set()
    explicit=set()
    non_drives=set()
    features=set()
    depth=0
    root=None
    for ev,e in ET.iterparse(BytesIO(osm_bytes),events=("start","end")):
        if ev=="start":
            depth+=1
            if depth==1:
                need(e.tag=="osm" and e.get("version")=="0.6" and root is None,"not OSM 0.6 XML")
                root=e
            need(depth<=3,"unsupported XML nesting")
            continue
        if depth==2:
            if e.tag in ("node","way","relation"):
                ident=e.get("id")
                need(ident and re.fullmatch("[1-9][0-9]*",ident) and (e.tag,ident) not in features,"ambiguous object ID")
                need(e.get("visible","true")=="true","deleted object not a snapshot")
                features.add((e.tag,ident))
                kinds[e.tag]+=1
                tags={}
                for ch in e.findall("tag"):
                    k,v=ch.get("k"),ch.get("v")
                    need(k and isinstance(v,str) and k not in tags,"ambiguous OSM tag")
                    tags[k]=v
                house=tags.get("addr:housenumber","").strip()
                entrance=tags.get("entrance","").strip() not in ("","no")
                building=tags.get("building","").strip() not in ("","no")
                if house:
                    counters["numbered_objects"]+=1
                    counters["numbered_buildings"]+=int(building)
                    counters["numbered_entrances"]+=int(entrance)
                    counters["numbered_noncanonical_or_suffix"]+=int(not re.fullmatch("[1-9][0-9]*",house))
                    street=tags.get("addr:street")
                    locality=tags.get("addr:city")
                    if street and locality:
                        labels[locality.strip().casefold(),street.strip().casefold(),house.casefold()]+=1
                    else:
                        counters["numbered_without_literal_locality_or_street"]+=1
                    if e.tag=="node": addr_nodes.add(ident)
                if entrance and e.tag=="node": entrances.add(ident)
                if e.tag=="way":
                    nodes=[n.get("ref") for n in e.findall("nd")]
                    need(all(n and re.fullmatch("[1-9][0-9]*",n) for n in nodes),"bad way reference")
                    if tags.get("highway")=="service" and tags.get("service")=="driveway" and len(nodes)>=2:
                        counters["driveway_ways"]+=1
                        ends={nodes[0],nodes[-1]}
                        drives.update(ends)
                        if tags.get("motorcar")=="yes":
                            counters["driveway_ways_with_motorcar_yes_tag"]+=1
                            explicit.update(ends)
                    elif tags.get("highway") in ("footway","steps","pedestrian"):
                        non_drives.update(nodes)
            else:
                need(e.tag in ("bounds","note","meta"),"unknown top-level element")
            root.remove(e); e.clear()
        depth-=1
    need(root is not None and depth==0,"incomplete XML")
    counters.update({"entrance_nodes":len(entrances),"address_nodes":len(addr_nodes),
        "address_nodes_on_driveway_endpoint":len(addr_nodes & drives),
        "entrance_nodes_on_driveway_endpoint":len(entrances & drives),
        "address_nodes_on_motorcar_yes_driveway_endpoint":len(addr_nodes & explicit),
        "address_nodes_on_pedestrian_way":len(addr_nodes & non_drives),
        "duplicate_literal_label_groups":sum(i>1 for i in labels.values())})
    for k in ("numbered_objects","numbered_buildings","numbered_entrances","numbered_noncanonical_or_suffix",
              "numbered_without_literal_locality_or_street","driveway_ways","driveway_ways_with_motorcar_yes_tag"):
        counters.setdefault(k,0)
    gaps=["NO_INDEPENDENT_CIVIC_RECORD","NO_VERIFIED_VEHICLE_PERMISSION","NO_SURVEYED_APPROACH_TO_TYPED_EDGE"]
    if not counters["numbered_objects"]:gaps.append("NO_HOUSE_NUMBER_IN_THIS_SNAPSHOT")
    if edition_sha256 is None:gaps.append("NO_PHYSICAL_EDITION_IDENTIFIED")
    if counters["duplicate_literal_label_groups"]:gaps.append("REPEATED_SOURCE_LABEL_NOT_AN_IDENTITY")
    return {"schema":"omega022-address-observations-v1","status":HOLD,"source_sha256":expected_sha256,
            "edition_sha256":edition_sha256,"object_counts":dict(sorted(kinds.items())),
            "counts":dict(sorted(counters.items())),"data_gaps":gaps,
            "point_s8_ready":False,"real_s8_emitted":0,"driving_allowed":False}

def _day(x):
    need(isinstance(x,str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}",x),"invalid date")
    return date.fromisoformat(x)

def _xyz(x):
    return type(x) is list and len(x)==3 and all(type(i) is int and abs(i)<2**40 for i in x)

def assess_packet(source_documents, *, pins, as_of, mp0_bytes, edition_sha256, read_edges):
    """Diagnostic packet, not a tool to verify who supplied a document.
    Caller must independently approve each authority, source, role, digest and date.
    read_edges(mp0_bytes) must be an independent reader of those exact bytes
    yielding {key,street,typed_nodes,xyz,metric_space,straight}. Side is geometric
    LEFT/RIGHT, position is an exact fraction: neither is an OEM wire value.
    On success returns non-navigable diagnostic candidate, never a real S8.
    """
    out={"schema":"omega022-address-packet-v1","status":HOLD,"source_candidate":False,
         "real_s8_emitted":0,"driving_allowed":False}
    try:
        roles={"civic","permission","survey"}
        need(type(source_documents) is dict and type(pins) is dict and set(source_documents)==set(pins)==roles,"three independent sources required")
        need(type(mp0_bytes) is bytes and len(mp0_bytes)>0 and hx(mp0_bytes)==edition_sha256,"wrong MP0 edition")
        now=_day(as_of); seen=set(); sem={}
        for role in sorted(roles):
            raw=source_documents[role]; pin=pins[role]
            need(type(pin) is dict and set(pin)=={"sha256","authority","record_id"} and
                 type(raw) is bytes and 0<len(raw)<=65536 and hx(raw)==pin["sha256"],"unverified or changed source bytes")
            d=json.loads(raw,object_pairs_hook=pairs)
            need(isinstance(d,dict) and set(d)=={"role","authority","record_id","from","through","evidence"} and d["role"]==role and
                 d["authority"]==pin["authority"] and d["record_id"]==pin["record_id"] and
                 all(isinstance(d[k],str) and d[k].strip() for k in ("authority","record_id")),"source identity mismatch")
            auth=d["authority"].strip().casefold()
            need(auth not in seen,"independent authorities required")
            seen.add(auth)
            need(_day(d["from"])<=now<=_day(d["through"]),"claim outside validity")
            sem[role]=d["evidence"]
        a,p,s=sem["civic"],sem["permission"],sem["survey"]
        need(type(a) is dict and set(a)=={"locality","street","house","building"} and
             all(type(v) is str and 0<len(v.strip())<=160 for v in a.values()),"incomplete civic key")
        need(type(p) is dict and set(p)=={"building","approach","vehicle","unconditional","public","contested"} and
             p["building"]==a["building"] and type(p["approach"]) is str and bool(p["approach"].strip()) and
             p["vehicle"]=="motorcar" and p["unconditional"] is True and p["public"] is True and p["contested"] is False,"insufficient vehicle permission")
        need(type(s) is dict and set(s)=={"building","approach","edition_sha256","edge_key","typed_nodes","access_xy_z","road_contact_xy_z","metric_space","side","position","street"} and
             s["building"]==a["building"] and s["approach"]==p["approach"] and s["edition_sha256"]==edition_sha256 and s["street"]==a["street"],"survey or edition mismatch")
        edges=[e for e in read_edges(mp0_bytes) if e["key"]==s["edge_key"]]
        need(len(edges)==1,"missing or ambiguous physical edge")
        edge=edges[0]
        need(edge["street"]==s["street"] and edge["typed_nodes"]==s["typed_nodes"] and edge["straight"] is True and
             type(edge["typed_nodes"]) is list and len(edge["typed_nodes"])==2 and edge["typed_nodes"][0]!=edge["typed_nodes"][1] and
             type(s["metric_space"]) is str and s["metric_space"] and edge["metric_space"]==s["metric_space"] and
             type(edge["xyz"]) is list and len(edge["xyz"])==2,"wrong oriented typed edge or metric frame")
        o,t=edge["xyz"]; q=s["road_contact_xy_z"]; b=s["access_xy_z"]
        need(all(_xyz(k) for k in (o,t,b,q)) and o[2]==t[2]==q[2]==b[2],"mismatched levels")
        dx,dy=t[0]-o[0],t[1]-o[1]
        cross=lambda x,y:dx*y-dy*x
        need((dx or dy) and cross(q[0]-o[0],q[1]-o[1])==0,"contact not on straight edge")
        frac=Fraction((q[0]-o[0])*dx+(q[1]-o[1])*dy,dx*dx+dy*dy)
        need(0<frac<1 and type(s["position"]) is list and len(s["position"])==2 and
             all(type(n) is int for n in s["position"]) and s["position"]==[frac.numerator,frac.denominator],"contact position not independently reproduced")
        turn=cross(b[0]-q[0],b[1]-q[1])
        need(turn!=0 and s["side"]==("LEFT" if turn>0 else "RIGHT"),"unverified road side")
        num=re.fullmatch(r"([1-9][0-9]{0,5})([^\W\d_]{0,4})",a["house"])
        need(num is not None and int(num[1])<262144,"unsupported civic number")
        out.update(source_candidate=True,position=s["position"],side=s["side"],parity="ODD" if int(num[1])%2 else "EVEN",
                   suffix_present=bool(num[2]),wire_ready=False,reason="NO_NATIVE_POSITION_OR_WRITER_AUTHORIZATION")
    except (ValueError,TypeError,KeyError,IndexError,OverflowError) as e:
        out["reason"]=str(e)
    return out

if __name__=="__main__":
    pa=argparse.ArgumentParser(description=__doc__);pa.add_argument("snapshot",type=Path)
    pa.add_argument("--sha256",required=True);pa.add_argument("--edition-sha256")
    a=pa.parse_args()
    print(canon(assess_snapshot(a.snapshot.read_bytes(),expected_sha256=a.sha256,edition_sha256=a.edition_sha256)).decode(),end="")
