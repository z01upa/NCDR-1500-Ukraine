#!/usr/bin/env python3
"""Read-only ODbL candidate and OEM baseline. Never emits a map or route."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import struct
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import graph, mp0
from tools.first_street_gate import EUZ, SH4, digest

TILE, JOIN, WAY = 1770, "189", "689605207"
NODES = ("5398869695", "6227965864", "6227965873", "4783073071")


def check(source, osm, history):
    sys.path.insert(0,str(history))
    from decoder import decode_mp0_polylines, decode_runs
    source_hash=digest(source)
    if source_hash != EUZ:
        raise ValueError("requires pinned OEM EUZ source")
    raw=mp0.raw_block(source,TILE)
    table=mp0.block(source,TILE)
    s,c=zip(*struct.iter_unpack("<HH",raw[:44]))
    coords,_=decode_runs(raw,s[0],s[1],c[0])
    g=graph.from_block(raw,TILE)
    node=graph.inspect(g,"node:"+JOIN)
    if not node["valid"] or node["incident_edges"] != ["314"]:
        raise ValueError("unexpected original junction topology")
    physical=int(JOIN)
    node_raw=raw[s[4]+physical*10:s[4]+physical*10+10]
    src=Path(osm)
    if src.stat().st_size>16*1024*1024:
        raise ValueError("OSM sample too large")
    xml=src.read_bytes()
    if b"<!DOCTYPE" in xml or b"<!ENTITY" in xml:
        raise ValueError("unexpected XML declaration")
    doc=ET.fromstring(xml)
    w=doc.find("way[@id='%s']" % WAY)
    if w is None:
        raise ValueError("pinned OSM way not present")
    tags={t.get("k"):t.get("v") for t in w.findall("tag")}
    ids=tuple(n.get("ref") for n in w.findall("nd")[:4])
    if ids!=NODES or tags.get("name")!="Žižkova" or tags.get("highway")!="residential":
        raise ValueError("OSM candidate changed; do not silently reuse the old proposal")
    ll={n.get("id"):(float(n.get("lon")),float(n.get("lat"))) for n in doc.findall("node") if n.get("id") in ids}
    points=[ll[n] for n in ids]
    xscale=111195*math.cos(math.radians(points[0][1]))
    def proj(xy):
        return xy[0]*xscale,xy[1]*111195
    def point_seg(p,a,b):
        dx,dy=b[0]-a[0],b[1]-a[1]
        q=dx*dx+dy*dy
        k=max(0,min(1,((p[0]-a[0])*dx+(p[1]-a[1])*dy)/q)) if q else 0
        return math.dist(p,(a[0]+k*dx,a[1]+k*dy))
    xs,ys=zip(*points)
    box=table["bbox_raw"]
    if not all(box[0] <= x*1e5 <= box[2] and box[1] <= y*1e5 <= box[3] for x,y in points):
        raise ValueError("real candidate exits original tile")
    _, rows, _ = mp0._index(mp0._key(source))
    margin=200
    tiles=[i for i,(x,y,X,Y,*_) in enumerate(rows) if x<max(xs)*1e5+margin and X>min(xs)*1e5-margin and y<max(ys)*1e5+margin and Y>min(ys)*1e5-margin]
    geometry=[]
    for bid in tiles:
        for line in decode_mp0_polylines(mp0.raw_block(source,bid)):
            ps=[proj((x/1e5,y/1e5)) for x,y in line["coordinates_integer"]]
            geometry.extend((bid,line["edge"],a,b) for a,b in zip(ps,ps[1:]))
    pts=list(map(proj,points))
    join=proj(tuple(x/1e5 for x in coords[physical]))
    distance=math.dist(join,pts[0])
    samples=[]
    total=0
    for a,b in zip(pts,pts[1:]):
        gap=math.dist(a,b)
        steps=max(1,math.ceil(gap/5))
        for i in range(steps):
            f=i/steps
            samples.append((total+gap*f,tuple(x+f*(y-x) for x,y in zip(a,b))))
        total+=gap
    samples.append((total,pts[-1]))
    nearest=[]
    for travelled,k in samples:
        d,bid,e=min((point_seg(k,a,b),bi,e) for bi,e,a,b in geometry)
        nearest.append({"along_m":round(travelled,2),"nearest_m":round(d,2),"block":bid,"edge":e})
    if distance>1 or nearest[-1]["nearest_m"]<30:
        raise ValueError("candidate no longer meets spatial controls")
    proposed_end=tuple(round(v*1e5) for v in points[-1])
    if proposed_end in coords:
        raise ValueError("new terminal coordinate already a primary node")
    slot=int.from_bytes(node_raw[4:6],"little")
    if slot==0:
        raise ValueError("unexpected candidate slot, do not guess its use")
    inc_edges={str(x["edge"]):x for x in decode_mp0_polylines(raw) if x["edge"] in (314,slot)}
    if digest(source)!=source_hash:
        raise ValueError("original changed")
    return dict(status="REFUSED_BEFORE_NEW_STREET_MUTATION",original_sha256=source_hash,original_unchanged=True,
                block=TILE,original_raw_sha256=table["raw_sha256"],osm={"source":"https://www.openstreetmap.org/way/"+WAY,
                "extract_sha256":hashlib.sha256(xml).hexdigest(),"way_version":w.get("version"),"id":WAY,"name":tags["name"],
                "tags":tags,"node_ids":ids,"points_lon_lat":points,"attribution":"© OpenStreetMap contributors, ODbL"},
                geographic_check={"tiles_checked":tiles,"join_distance_m":distance,"street_span_m":total,
                "samples":nearest,"coverage_claim":"spatial comparison; not proof of named OEM identity or live traffic"},
                original={"road_edge_count":c[5],"primary_physical_rows":c[4],"join_node":physical,
                "join_oem_xy":coords[physical],"incidence":[314],"edge_314":inc_edges["314"],
                "first_other_word":slot,"edge_with_same_numeric_id_unbound":inc_edges.get(str(slot))},
                proposed={"new_edge_id":c[5],"new_node_coordinate":proposed_end,
                          "endpoint_ids":"Join 189; terminal index not assigned before spatial/ID rules are established"},
                blockers=["S4 join degree 1→2 consumes opaque nonzero word at +4; equals 291 but semantic ownership is not known",
                          "New S0/S4 node placement and dependent primary indices are not proven",
                          "Direction/access and S6–S9/RT requirements are unverified",
                          "No proven S8 row construction for the new edge or Žižkova OEM search hit"],
                structural_valid="NOT_TESTED_NO_OUTPUT",oem_edge_read="NOT_TESTED_NO_NEW_EDGE",
                oem_search="NOT_TESTED",oem_route="NOT_TESTED",hardware="HARDWARE_UNVERIFIED")


def replay_original(source,module_root):
    section=module_root/"modules"/"NavigationRem.dll"/"section_0.bin"
    if digest(section)!=SH4 or digest(source)!=EUZ:
        raise ValueError("unpinned firmware/data")
    sys.path.insert(0,str(module_root))
    from verify_graph_readers import Machine
    raw=mp0.raw_block(source,TILE)
    s,c=zip(*struct.iter_unpack("<HH",raw[:44]))
    original=raw[s[5]:s[6]]
    ram,stats=Machine().run(0x0304D8A0,original,c[5],16*c[5])
    expected=b"".join(original[i:i+10]+bytes.fromhex("a5a5")+original[i+10:i+14]
                      for i in range(0,len(original),14))
    if ram!=expected or stats["memcpy_hooks"]!=0:
        raise ValueError("OEM routine did not match independent record projection")
    return dict(status="OEM_EDGE_READ_VERIFIED_ORIGINAL_ONLY",row_count=c[5],
                existing_edge=314,existing_edge_terminal_words=struct.unpack_from("<HH",ram,314*16+6),
                existing_edge_length_field=struct.unpack_from("<I",ram,314*16+12)[0],
                ram_sha256=hashlib.sha256(ram).hexdigest(),stats=stats,entry="0x0304D8A0")


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source",type=Path,required=True)
    ap.add_argument("--osm",type=Path,required=True)
    ap.add_argument("--historical-geometry",type=Path,required=True)
    ap.add_argument("--module-root",type=Path,help="Optional recovered OEM code and bounded p-code runner")
    ar=ap.parse_args()
    report=check(ar.source,ar.osm,ar.historical_geometry)
    if ar.module_root:
        report["original_oem_reader"]=replay_original(ar.source,ar.module_root)
    print(json.dumps(report,ensure_ascii=False,indent=2))
