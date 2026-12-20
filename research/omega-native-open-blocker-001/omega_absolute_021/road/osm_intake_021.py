"""Versioned, streaming neutral OSM intake. No native writer or access inference.

The sink stages records privately and commits only after SHA, XML integrity and
identity checks. Use this for a dated, externally acquired OSM XML snapshot;
it does not claim the map is complete or fetch live routes.
"""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
import xml.etree.ElementTree as ET
from scale_021 import HOLD, canonical, digest, modules, require

MAX_BYTES=192*1024*1024
MAX_FEATURES=2_000_000
KINDS=("node","way","relation")

def ingest_snapshot(baseline, stream, expected_sha256, sink):
    """sink.{begin(snapshot),put(record),commit(receipt),abort()}. Returns aggregate receipt.
    Seekable source not required. Preserve object revision, raw coordinate text,
    observed tags, exact ordered references, and way-segment occurrence identities.
    """
    require(re.fullmatch("[0-9a-f]{64}",expected_sha256 or ""),"exact source SHA-256 required")
    mod=modules(baseline).osm; sha=sha256();counts=Counter(); stored=set(); refer=set()
    xml=ET.XMLPullParser(events=("start","end"));root=None;depth=0;total=0;overlap=b""
    obligations=Counter();nseg=0
    sink.begin(expected_sha256)
    try:
        while True:
            chunk=stream.read(65536)
            if not chunk:break
            require(type(chunk) is bytes and len(chunk)<=65536,"source stream must be binary and bounded")
            sha.update(chunk);total+=len(chunk)
            require(total<=MAX_BYTES,"snapshot exceeds input bound")
            probe=(overlap+chunk).upper()
            require(b"\x00" not in chunk and b"<!DOCTYPE" not in probe and b"<!ENTITY" not in probe,
                "only plain UTF-8 OSM XML")
            overlap=probe[-12:]; xml.feed(chunk)
            for ev,e in xml.read_events():
                if ev=="start":
                    depth+=1
                    if depth==1:
                        require(root is None and e.tag=="osm" and e.get("version")=="0.6","not an OSM 0.6 snapshot")
                        root=e
                    require(depth<=3,"unexpected nested OSM content")
                    continue
                if depth==2:
                    if e.tag in ("bounds","note","meta"):
                        require(not len(e),"nested metadata")
                    else:
                        require(e.tag in KINDS and e.get("visible","true")=="true" and not (e.text or "").strip(),
                            "unsupported, incomplete or deleted snapshot object")
                        kind=e.tag;ident=mod.identifier(e.get("id"));version=mod.identifier(e.get("version"),1<<30)
                        require((kind,ident) not in stored and len(stored)<MAX_FEATURES,"ambiguous/mixed object or object bound")
                        stored.add((kind,ident)); counts[kind]+=1
                        tags={}; refs=[];members=[]
                        for ch in e:
                            require(not len(ch) and not (ch.text or "").strip() and not (ch.tail or "").strip(),"nested feature data")
                            if ch.tag=="tag":
                                k=ch.get("k");v=ch.get("v")
                                require(set(ch.attrib)=={"k","v"} and 1<=len(k)<=128 and len(v)<=1024 and
                                    k not in tags and len(tags)<96,"invalid tag")
                                tags[k]=v
                            elif ch.tag=="nd" and kind=="way":
                                require(set(ch.attrib)=={"ref"} and len(refs)<8192,"invalid ordered way reference")
                                ref=mod.identifier(ch.get("ref")); refs.append(ref);refer.add(("node",ref))
                            elif ch.tag=="member" and kind=="relation":
                                t,r=ch.get("type"),ch.get("role")
                                require(set(ch.attrib)=={"type","ref","role"} and t in KINDS and len(r)<=128 and
                                    len(members)<512,"invalid ordered relation member")
                                ref=mod.identifier(ch.get("ref")); members.append([t,ref,r]);refer.add((t,ref))
                            else: raise ValueError("unknown source field")
                        rec=dict(type=kind,id=ident,version=version,tags=tags,members=members,
                            timestamp=e.get("timestamp"),source_revision=[kind,ident,version],
                            source_sha256=expected_sha256)
                        if kind=="node":
                            xy=[e.get("lon"),e.get("lat")];rec.update(coordinate_text=xy,
                                quantized_xy=[mod.decimal(a,lim) for a,lim in zip(xy,(180,90),strict=True)])
                        if kind=="way":
                            require(len(refs)>=2 or "highway" not in tags,"short road way")
                            rec["ordered_nodes"]=refs
                            if "highway" in tags:nseg+=len(refs)-1
                        # Non-modeled tags stay in the full record. Mark ordinary movement-
                        # sensitive and completely unclassified tags for analysis, never pass.
                        policy=mod.policy(rec)
                        remaining=set(tags)-set(policy)-{"highway","name","source","ref","area"}
                        rec["policy_review"]={"detected":sorted(policy),"unclassified":sorted(remaining)}
                        obligations["detected"]+=bool(policy);obligations["unclassified"]+=bool(remaining)
                        rec["record_sha256"]=digest(canonical(rec));sink.put(rec)
                    root.remove(e);e.clear()
                depth-=1
        xml.close()
        require(sha.hexdigest()==expected_sha256,"snapshot checksum mismatch")
        require(root is not None and depth==0 and counts["node"] and counts["way"],"incomplete road snapshot")
        pending=refer-stored
        receipt=dict(schema="omega021-neutral-osm-intake-v1",source_sha256=expected_sha256,
             bytes=total,object_counts={k:counts[k] for k in KINDS},highway_segments=nseg,
             unresolved_unique_source_references=len(pending),
             source_policy_obligations=dict(obligations),source_time_verified_current=False,
             native_projection=False,driving_permission=False,status=HOLD,
             attribution="© OpenStreetMap contributors, ODbL 1.0 for real OSM data")
        sink.commit(receipt);return receipt
    except BaseException:
        sink.abort();raise
