"""Revision-bound S5 distance experiment for the existing MAP FACTORY. Never navigation-ready."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from decimal import Decimal
from xml.etree import ElementTree as ET

BASE_FILE = "Region.NON_DRIVABLE_FIXTURE.mp0lab"
OUTPUT_FILE = "Region.metric.NON_DRIVABLE_FIXTURE.mp0lab"
RECEIPT = "METRIC_LAB_REVISION.json"
SUFFIX = ".METRIC_LAB_ONLY"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def require(ok, why):
    if not ok:
        raise ValueError(why)

def pinned(value):
    return isinstance(value,str) and re.fullmatch("[0-9a-f]{64}",value) is not None

def source_lengths(raw, report, metres):
    require(sha(raw)==report["source_sha256"],"source report digest mismatch")
    require(b"<!DOCTYPE" not in raw.upper() and b"<!ENTITY" not in raw.upper(),"unsupported XML declaration")
    needed={}; all_nodes=set()
    for w,i,a,b in report["retained_way_segment_node_ids"]:
        require(type(i) is int and i>=0 and a!=b,"invalid retained segment")
        group=needed.setdefault(w,{})
        require(i not in group,"duplicate retained way segment")
        group[i]=(a,b)
        all_nodes.update((a,b))
    from io import BytesIO
    coords={}; seen=set()
    events=ET.iterparse(BytesIO(raw),events=("start","end"))
    _,root=next(events)
    require(root.tag=="osm","expected OSM XML")
    for event,el in events:
        if event!="end": continue
        if el.tag in ("remark","error"): raise ValueError("incomplete source")
        if el.tag=="node":
            n=int(el.attrib["id"])
            if n in all_nodes:
                require(n not in coords,"duplicate retained node")
                xy=(Decimal(el.attrib["lon"]),Decimal(el.attrib["lat"]))
                require(-180<=xy[0]<=180 and -90<=xy[1]<=90,"invalid WGS84 location")
                coords[n]=xy
        elif el.tag=="way":
            w=int(el.attrib["id"])
            if w in needed:
                require(w not in seen,"duplicate retained way")
                seen.add(w)
                refs=[int(n.attrib["ref"]) for n in el.findall("nd")]
                for i,(a,b) in needed[w].items():
                    require(sorted(refs[i:i+2])==sorted((a,b)),"retained endpoint provenance mismatch")
        else:
            if el.tag!="relation": continue
        el.clear()
        root.remove(el)
    require(seen==set(needed) and set(coords)==all_nodes,"incomplete retained source dependencies")
    out={}
    for group in needed.values():
        for a,b in group.values():
            x,y=(coords[a],coords[b])
            k=tuple(sorted(tuple(round(t*100000) for t in pt) for pt in (x,y)))
            mm=round(1000*metres(x,y))
            require(mm>0 and k[0]!=k[1] and k not in out,"zero or ambiguous source edge")
            out[k]=mm
    require(out,"no source lengths")
    return out

def reconcile_replicas(blob, source):
    """Use separate software MP0 reader to prove 1 local or 2 reciprocal copies."""
    from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify
    graph=verify(blob)
    edges={tuple(map(tuple,row)) for row in graph["logical_edges"]}
    cross={tuple(map(tuple,row["coordinates"])) for row in graph["links"]}
    require(edges==set(source) and cross<=edges,"source vs MP0 topology mismatch")
    return len(cross)

def from_args(a, raw, inputs, canonical, write_new):
    base=a.geometry_base
    require(base.is_dir() and not base.is_symlink() and base.name.endswith(".GEOMETRY_ONLY"),
            "pinned geometry directory required")
    require(pinned(a.geometry_sha256),"external geometry SHA-256 required")
    require(a.out.name.endswith(SUFFIX) and not a.out.is_symlink(),"metric-only directory required")
    require(not any(p.is_symlink() for p in (base/BASE_FILE,base/"LAB_REVISION.json")),"symlink in pinned base")
    old=(base/BASE_FILE).read_bytes()
    require(sha(old)==a.geometry_sha256,"geometry SHA-256 mismatch")
    old_receipt_raw=(base/"LAB_REVISION.json").read_bytes()
    old_receipt=json.loads(old_receipt_raw)
    require(old_receipt["schema"]=="ncdr-region-geometry-v1" and old_receipt["release"]=="NO_GO"
            and old_receipt["inputs"]==inputs and old_receipt["gates"]["STRUCTURAL_READBACK"]=="PASS",
            "geometry receipt does not match pinned input")
    require(old_receipt["report"]["artifact"]["sha256"]==a.geometry_sha256,"geometry receipt hash mismatch")
    sys.path.insert(0,str(a.base.resolve()/"evidence/omega-phoenix/transport"))
    from metric import compile_metric,audit,metres
    from ncdr234_length_encoder import encode_mm
    distances=source_lengths(raw,old_receipt["report"]["source"],metres)
    replicas=reconcile_replicas(old,distances)
    words=[]
    for mm in distances.values():
        try:n=encode_mm(mm)
        except ValueError as exc:raise ValueError("source length not representable under experimental S5 unit") from exc
        require(n<1<<24,"source length exceeds experimental S5 field profile")
        words.append(n)
    def inspect(folder):
        require(folder.is_dir() and not folder.is_symlink(),"unsafe metric output")
        require({p.name for p in folder.iterdir()}=={OUTPUT_FILE,RECEIPT},"unexpected metric output")
        require(not any(p.is_symlink() or not p.is_file() for p in folder.iterdir()),"unsafe metric output member")
        v=(folder/OUTPUT_FILE).read_bytes()
        audited=audit(old,distances,v)
        require(audited["reciprocal_pairs"]==replicas and audited["physical_S5"]==len(distances)+replicas,
                "metric output lost a reciprocal edge copy")
        return {
            "schema":"ncdr-region-metric-experiment-v1","inputs":inputs,
            "geometry_sha256":a.geometry_sha256,"geometry_receipt_sha256":sha(old_receipt_raw),
            "source_profile":"consecutive WGS84 vertices; Vincenty inverse rounded to millimetres",
            "operand_profile":"nearest default manoeuvre-foot candidate; not verified for general native routing",
            "measured_segments_encoded_as_one":words.count(1),
            "original_placeholder_operands_reinterpreted":False,
            "audit":audited,"navigation_ready":False,"release":"NO_GO",
        }
    def check(folder):
        result=inspect(folder)
        require((folder/RECEIPT).read_bytes()==canonical(result),"metric receipt disagrees with independent readback")
        return result
    if a.mode=="metric-verify" or (a.resume and a.out.exists()):
        return check(a.out)
    require(not os.path.lexists(a.out),"metric output already exists")
    with tempfile.TemporaryDirectory(dir=a.out.parent,prefix=".metric-lab-") as td:
        stage=Path(td)/"candidate"
        stage.mkdir()
        # Independent compiler's staged output is re-read before atomic publication.
        write_new(stage/OUTPUT_FILE,compile_metric(old,distances))
        # The auditor expects the exact two-member envelope, including receipt.
        write_new(stage/RECEIPT,b"")
        result=inspect(stage)
        (stage/RECEIPT).unlink()
        write_new(stage/RECEIPT,canonical(result))
        stage.rename(a.out)
        return result
