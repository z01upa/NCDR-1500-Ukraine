#!/usr/bin/env python3
"""Recompile real MP0 containers for a fictional asymmetric/tied control. No OEM assets."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import sys

TREE=Path("research/omega-native-open-blocker-001")
OLD=TREE/"omega_absolute_021"
NO_GO="BLOCKER 001 / NO_GO"

from copy import deepcopy
from hashlib import sha256
import xml.etree.ElementTree as ET

def fixture(base20, mode, layout):
    """Extend the fictional two-parcel control by a geometric mirror, not extra area."""
    import scale_021 as sc
    if mode not in ("tie","gate","longer","reverse_one_arm","first_gate"):
        raise ValueError("unsupported declared causal edit")
    raw,decl,_,_=sc.provenance(base20,2)
    x=ET.fromstring(raw)
    n=ET.SubElement(x,"node",id="104",version="3",lon="0.02145",lat="0.00080" if mode!="longer" else "0.00090")
    if mode=="first_gate":
        old=x.find("node[@id='103']")
        ET.SubElement(old,"tag",k="barrier",v="gate")
        ET.SubElement(old,"tag",k="access",v="private")
    if mode=="gate":
        ET.SubElement(n,"tag",k="barrier",v="gate")
        ET.SubElement(n,"tag",k="access",v="private")
    decl["nodes"]["104"]=["P00",0]
    for new,old,ends in ((1010,1003,(101,104)),(1011,1004,(104,102))):
        w=deepcopy(x.find("way[@id='%d']"%old)); w.set("id",str(new))
        for e,nd in zip(ends,w.findall("nd"),strict=True):
            nd.set("ref",str(e))
        if mode=="reverse_one_arm" and new==1010:
            ET.SubElement(w,"tag",k="oneway",v="-1")
        x.append(w)
        decl["ways"][str(new)]=deepcopy(decl["ways"][str(old)])
    xml=ET.tostring(x,encoding="utf-8",xml_declaration=True)
    decl["source_sha256"]=sha256(xml).hexdigest()
    return sc.compile_claims(base20,xml,decl,layout)

def check(condition,msg):
    if not condition: raise ValueError(msg)

def encode(x):
    return (json.dumps(x,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False)+"\n").encode()

def logical(rows):
    return [[r[k] for k in ("logical_edge","direction_side","first_offset","last_offset")] for r in rows]

def run(base21,hist):
    sys.path[:0]=[str(base21/OLD/"road"),str(base21/OLD/"navigation")]
    import route_scale_021 as orig
    from replay_navigation_021 import image_readback,replay as replay21
    import route_choice_022 as choice
    # Source + positive wire decoding, plus an exact replay against the frozen receipt.
    old=replay21(hist/"r20",hist)
    old_wire=orig.wire(old)
    check(old_wire==(base21/OLD/"navigation/ROUTE-021.json").read_bytes(),"historical result drift")
    out={}; painted=0
    for variant in ("tie","first_gate","gate","longer","reverse_one_arm"):
        other=None; otherphysical=None; paint=None
        cases={}
        for layout in "AB":
            blob,pin,raw=fixture(hist/"r20",variant,layout)
            g=orig.RouteGraph(raw)
            a,b="START_DOOR","END_DOOR"
            w=g.route(a,b)
            c=choice.certify(g,a,b)
            rr=c["alternatives"]
            expected=2 if variant=="tie" else 1
            check(c["classification"]==("MULTIPLE_SIMPLE_SHORTEST" if expected==2 else "UNIQUE_SIMPLE_SHORTEST") and
                  c["stored_units"]==1548 and len(rr)==expected and w["rows"]==rr[0],"choice, sum or canonical witness")
            expected_rows=[["WRT_S0","WRV_S0","WRW_S0","WRY_S0","WUL_S0","WUM_S0"],
                           ["WRT_S0","WS2_S0","WS3_S0","WRY_S0","WUL_S0","WUM_S0"]]
            expect=expected_rows if variant=="tie" else expected_rows[1:] if variant=="first_gate" else expected_rows[:1]
            check([[r["logical_edge"] for r in rows] for rows in rr]==expect,"wrong tied corridor")
            sig=[logical(v) for v in rr]
            phys=[[r["physical_s5"] for r in rows] for rows in rr]
            check(all(sum(r["clipped_piece_units"] for r in rows)==1548 and
                rows[0]["first_offset"]*2==rows[0]["stored_full_edge_units"] and
                rows[-1]["last_offset"]*2==rows[-1]["stored_full_edge_units"] and
                sum(r["reciprocal_physical_s5"] is not None for r in rows)==1 for rows in rr),
                "stale S8 or reciprocal clipping")
            images=[]
            for rows in rr:
                distinct={**w,"rows":rows}
                images.append([image_readback(orig.diagram_png(g,distinct,width=400,height=240,quarters=q),400,240)["sha256"] for q in range(4)])
            painted+=sum(len(v) for v in images)
            check(len({tuple(v) for v in images})==len(rr),"different geometry collapsed into identical rasters")
            if other is not None:
                check(other==sig and images==paint and phys!=otherphysical,"physical IDs affected logical choice or drawing")
            other,otherphysical,paint=sig,phys,images
            reverse=choice.certify(g,b,a)
            check(reverse["classification"]=="NO_ADMISSIBLE_STRICT_WALK" and reverse["stored_units"] is None,"reverse was allowed")
            check(choice.certify(g,a,a)["classification"]=="COINCIDENT_POSITION","same anchor was not separate")
            check(choice.certify(g,a,b,max_prefix=1)["classification"]=="HELD_WORK_BOUND" and
                  choice.certify(g,a,b,max_states=1)["classification"]=="HELD_WORK_BOUND","capacity promoted to uniqueness")
            needkeys=["source","target","classification","stored_units","work"]
            cases[layout]={k:c[k] for k in needkeys}
            cases[layout].update(pins={k:c[k] for k in orig.ID},container_bytes=len(blob),
                                 strict_reverse=reverse["classification"],alternatives=[{"logical":v,"physical_s5":p,
                                 "diagnostic_rgb_sha256_0_90_180_270":gpx} for v,p,gpx in zip(sig,phys,images,strict=True)])
        out[variant]=cases
    # Cross-check independently re-expanded optimum on a production-sized LAB edition.
    from scale_021 import build
    scaled={}
    for n in (12,32,64,96):
        vv={}
        for lay in "AB":
            blob,_,ro=build(hist/"r20",n,lay)
            graph=orig.RouteGraph(ro)
            c=choice.certify(graph,"START_DOOR","END_DOOR")
            w=graph.route("START_DOOR","END_DOOR")
            check(c["classification"]=="UNIQUE_SIMPLE_SHORTEST" and c["stored_units"]==w["clipped_stored_metric_units"]
                  and c["alternatives"]==[w["rows"]],"scaled unique decision disagrees")
            vv[lay]={"classification":c["classification"],"stored_units":c["stored_units"],
                     "rows":len(w["rows"]),"container_sha256":sha256(blob).hexdigest(),"work":c["work"]}
        scaled[n]=vv
    check(painted==48,"expected RGB readback count changed")
    facts=dict(schema="omega022-lab-route-tie-causality-v1",status=NO_GO,exact_base="0d7d9257dcc30aa00804a17d05b9c884ec55e854",
               prior_receipt_verified_sha256=sha256(old_wire).hexdigest(),prior_historic_decisions=old["ordered_historic_queries"],
               prior_scaled_directional=old["ordered_new_queries"],prior_rasters=old["diagnostic_rgb_frames_verified"],
               distinct_variants=out,scale_unique_proofs=scaled,probe_png_decodes=painted,real_osm_routed=False,
               native_SetDestination=False,native_RouteCalculation=False,native_Atlas=False,media_created=False,
               note="Unit: clipped stored metric, not metres/time/OEM cost. Ties refer to the declared fictional graph only.")
    return facts
if __name__=="__main__":
    p=ArgumentParser(description=__doc__);p.add_argument("base21",type=Path);p.add_argument("history",type=Path)
    a=p.parse_args();sys.stdout.buffer.write(encode(run(a.base21.resolve(),a.history.resolve())))
