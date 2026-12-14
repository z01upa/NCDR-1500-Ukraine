#!/usr/bin/env python3
"""Read-only regional MP0 index audit + bounded authentic OEM coordinate routines."""
import argparse
from collections import Counter
from decimal import Decimal,ROUND_HALF_UP
import hashlib
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0
from tools.first_street_gate import digest,EUZ
from tools.s4_field_291 import extract
from tools.ncdr217_s0 import phase_unpack,coordinates_payload,coord_reader,spatial_search,independent_binary

def quantize(pair):
    x,y=(Decimal(str(v)) for v in pair)
    if not -180<=x<=180 or not -90<=y<=90:
        raise ValueError("lon,lat outside signed geographic domain")
    return tuple(int((v*100000).quantize(Decimal(1),rounding=ROUND_HALF_UP)) for v in (x,y))

def contains(b,p):return b[0]<=p[0]<=b[2] and b[1]<=p[1]<=b[3]

def index_census(path,points,targets):
    key=mp0._key(path)
    d,rows,errors=mp0._index(key)
    profile=mp0.inspect(path)
    if profile["mode"]!="STRICT_KNOWN_PROFILE" or errors:raise ValueError("unverified source index")
    header=bytes.fromhex(d["header"]["hex"])
    global_box=struct.unpack_from("<4i",header,94)
    actual=(min(x[0] for x in rows),min(x[1] for x in rows),max(x[2] for x in rows),max(x[3] for x in rows))
    if actual!=global_box:raise ValueError("header bbox differs from union of descriptor extrema")
    for row in rows:
        if not (-18000000<=row[0]<=row[2]<=18000000 and -9000000<=row[1]<=row[3]<=9000000):raise ValueError("invalid spatial range")
    # Host rectangle filter only, never OEM address lookup.
    boxes=[x[:4] for x in rows]
    def blocks(p):
        return [i for i,b in enumerate(boxes) if contains(b,p)] if contains(global_box,p) else []
    h=Counter(len(blocks(p)) for p in points)
    selector_tail_start=114+24*len(rows)
    with path.open("rb") as f:
        f.seek(selector_tail_start)
        tail=f.read(4*len(rows))
    if len(tail)!=4*len(rows):raise ValueError("short reserved area")
    return dict(name=path.name,sha256=profile["sha256"],blocks=len(rows),header_bbox_1e5=global_box,
        bbox_envelope_matches_descriptors=True,point_hits={name:blocks(point) for name,point in targets.items()},
        route_vertex_hits=dict(sorted(h.items())),reserved_index_tail_bytes=len(tail),
        reserved_index_tail_nonzero_bytes=sum(bool(x) for x in tail),reserved_semantics="UNKNOWN; cannot treat zero-filled as write permission",
        scope="Physical descriptors only, not road coverage or an OEM parcel selection trace")

def authentic_coordinate_probe(src,rom,targets):
    if digest(src)!=EUZ:raise ValueError("unrecognized OEM control")
    raw=mp0.raw_block(src,1770)
    a,c=zip(*struct.iter_unpack("<HH",raw[:44]))
    original,_=coord_reader(raw[a[0]:a[1]],c[0],True)
    ci=189; ck=(*original[ci],0)
    baseline,ram=phase_unpack(rom,raw[a[0]:a[1]],original)
    b=spatial_search(rom,original,{},ck)
    if b["physical_index"]!=ci:raise ValueError("OEM known coordinate control failed")
    # The OEM match branch inspects its predecessor. Use one additional, real
    # OEM control coordinate as an ordinary leading row, not invented padding.
    leading=tuple(original[ci])
    if not all(leading<p for p in targets.values()):
        raise ValueError("control is not ordered before Ukrainian points")
    bare=sorted(set(targets.values()))
    prefix_issue=None
    try:
        spatial_search(rom,bare,{},(*bare[0],0))
    except ValueError as e:
        if "unmapped operand 15fffff4/4 at 03019d5c" not in str(e):raise
        prefix_issue={"instruction":"0x03019D5C","observation":"minimal host ABI fixture has no mapped predecessor of first row",
                      "scope":"not a claim about real OEM table allocation or a firmware defect"}
    samples=sorted(set([leading,*targets.values()]))
    # Each far-apart real coordinate gets its own absolute anchor, no fake geographic relocation.
    fixture=b"".join(struct.pack("<Hii",0,*p) for p in samples)
    independently_decoded,runs=coord_reader(fixture,len(samples),True)
    if independently_decoded!=samples:raise ValueError("independent S0 decoding mismatch")
    synth,ram=phase_unpack(rom,fixture,samples)
    positives={}
    negatives={}
    for name,p in targets.items():
        q=(*p,0)
        exact=spatial_search(rom,samples,{},q)
        expected=independent_binary(samples,{},q)
        moved=(p[0]+1,p[1],0)
        near=spatial_search(rom,samples,{},moved)
        if not exact["found"] or exact["physical_index"]!=expected or near["found"]:
            raise ValueError("point and negative search probes not reproduced")
        positives[name]=dict(exact,original_signed_xy=p,independent_expected_index=expected)
        negatives[name]=dict(near,query_one_raw_unit_east=moved)
    return dict(status="HOST_PERTURBATION",
        scope="OEM 0x0304D6F0 S0 decoder and 0x03019CE4 sorted coordinate binary search, direct ABI only",
        source_origin="Authenticated OEM control with independently checked known node plus synthetic S0 input built from real public Ukrainian coordinates",
        native_GPS_projection="NOT_EXECUTED", full_block_acceptance="NOT_EXECUTED",
        OEM_region_selection="NOT_EXECUTED",OEM_routing="NOT_EXECUTED",OEM_address_search="NOT_EXECUTED",
        control_node189_original=ck,control_readback=b,control_decode=baseline,
        ukrainian_sample_decode=synth,ukrainian_samples=positives,one_unit_east_controls=negatives,
        synthetic_transient_fixture_sha256=hashlib.sha256(fixture).hexdigest(),
        synthetic_fixture_bytes=len(fixture),independent_runs=runs,leading_authentic_control_row=leading,
        first_row_predecessor_boundary=prefix_issue,mp0_created=False)

def run(files,module,raw_path,report_path,out):
    raw=raw_path.read_bytes()
    report=json.loads(report_path.read_text())
    if hashlib.sha256(raw).hexdigest()!=report["sha256"]:
        raise ValueError("OSM snapshot disagrees with recorded hash")
    r=json.loads(raw)
    if r["code"]!="Ok" or not r["routes"]:raise ValueError("invalid external baseline")
    route=r["routes"][0]
    names=("Kharkiv","Dnipro","Kryvyi Rih")
    targets={name:quantize(v) for name,v in zip(names,report["requested_lon_lat"],strict=True)}
    points=[quantize(x) for x in route["geometry"]["coordinates"]]
    original=next(f for f in files if digest(f)==EUZ)
    indexes=[index_census(f,points,targets) for f in files]
    rom=extract(module)
    result=authentic_coordinate_probe(original,rom,targets)
    directory=out;directory.mkdir(parents=True,exist_ok=True)
    def put(n,v):(directory/n).write_text(json.dumps(v,indent=2,ensure_ascii=False)+"\n")
    put("UKRAINE_SPATIAL_ENCODING_SPEC.json",dict(
       coordinate_profile="u16 count of following deltas precedes signed LE i32 lon/lat × 100000 at each S0 run origin; independent scale controls from NCDR map research",
       runtime_expected="12-byte coordinate RAM entry and supplied zero tag; exact compare lon/lat/tag, not GPS input",
       points=targets,models=indexes,OSM_route_vertex_count=len(points),OSM_source=report["source"],OSM_sha256=report["sha256"],
       new_region_gate="No original MP0 rectangle contains any benchmark corridor vertex; OEM dataset/parcel discovery not yet reproduced.",
       rights="Map data © OpenStreetMap contributors, ODbL. No OEM proprietary bytes in report."))
    put("UKRAINIAN_COORDINATE_OEM_HARNESS.json",result)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("module","osm-raw","osm-report","out"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--sources",type=Path,nargs="+",required=True)
    a=p.parse_args();run(a.sources,a.module,a.osm_raw,a.osm_report,a.out)
