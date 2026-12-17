#!/usr/bin/env python3
"""Generate a non-writing dependency plan from verified input and stored probes."""
import argparse
from decimal import Decimal, ROUND_HALF_UP
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0
from tools.s4_field_291 import decode
from tools.first_street_gate import EUZ, digest


def coordinate(value):
    return int((Decimal(str(value))*100_000).quantize(Decimal("1"),rounding=ROUND_HALF_UP))


def plan(source,preflight,names,historical):
    if digest(source)!=EUZ:
        raise ValueError("unsupported original")
    sys.path.insert(0,str(historical))
    from decoder import decode_runs
    raw=mp0.raw_block(source,1770)
    s,c=zip(*struct.iter_unpack("<HH",raw[:44]))
    original,_=decode_runs(raw,s[0],s[1],c[0])
    h,edges=decode(raw)
    join=str(preflight["original"]["join_node"])
    nid=int(join)
    if h[nid]["adj"]!=[314] or not h[nid]["oracle_match"]:
        raise ValueError("join topology differs from baseline")
    O=preflight["osm"]["points_lon_lat"]
    points=[tuple(coordinate(v) for v in q) for q in O]
    snap=tuple(original[nid])
    if points[0]!=snap:
        raise ValueError("old join does not agree with quantized OSM")
    if points[-1] in original:
        raise ValueError("candidate endpoint is not new")
    expected_new_edge=c[5]
    target=next(z for z in names["pinned_controls"] if z["edge_key"]==314)
    row=raw[s[8]+target["row"]*11:s[8]+(target["row"]+1)*11]
    existing_iof=struct.unpack_from("<I",row,3)[0]
    if existing_iof!=target["iof_candidate"]:
        raise ValueError("existing name link mismatched")
    hz=points[-1][0]
    counts={"less":sum(a<hz for a,b in original),"equal":sum(a==hz for a,b in original),
            "greater":sum(a>hz for a,b in original)}
    nonmonotone=sum(b[0]<a[0] for a,b in zip(original,original[1:]))
    s8_keys=list(struct.unpack_from("<H",raw,s[8]+11*i)[0] for i in range(c[8]))
    return {
        "status":"PATCH_PLAN_BLOCKED_NO_NATIVE_WRITE","mp0_sha256":EUZ,"block":1770,
        "oem_source_vital_counts":dict(primary=c[0],s4_physical=c[4],s5=c[5],s8=c[8]),
        "geometry":{"source_way":preflight["osm"]["source"],"attribution":"© OpenStreetMap contributors, ODbL",
                    "raw_coordinate_scale":100000,"verified_snap_fields":True,"lon_lat":O,
                    "quantized_lon_lat":points,"measured_m":preflight["geographic_check"]["street_span_m"],
                    "raw_shape_prior_vertex_deltas":[[v[0]-u[0],v[1]-u[1]] for u,v in zip(points,points[1:-1])],
                    "terminal_coordinate":points[-1],"proposed_terminal_id":None},
        "only_undirected_control":{"existing_start_node":191,"join_node":nid,"existing_edge":314,
                                   "destination":"new end on Žižkova","candidate_edge_id_if_appended":expected_new_edge},
        "dependency_graph":[
            ["new terminal","S0","Physical order/stride and indexing policy not yet proven for insertion"],
            ["S0 identity","S4","Continuations are physical; all remapped nodes require pinned references"],
            ["S4 join 1→2","S5","OEM builder consumes +4 at degree 2; no other-consumer proof for current 291"],
            ["S5 ID and direction/flags","S6/S7/S8/S9/S10","Required rows, attributes and key ownership not fully verified"],
            ["S8 name key","IOF 116291 / RL ZIZKOVA","Existing references confirmed; reuse is conditional, no duplicate proposed"],
            ["S8 and routing/name payloads","IL and RT","No proof these files must change or can be left unchanged"],
            ["Block 1770 serialization","MP0 descriptor and following streams","Re-inflate and compare untouched streams; recalculated physical offsets if size changes"],
            ["New image","OEM edge/display/search/route","Each separately gated; no physical test performed"]],
        "spatial_checks":{"original_lon_inversions":nonmonotone,
                          "terminal_relative_to_original_x":counts,
                          "terminal_new_in_primary_coordinates":True,
                          "s8_keys_nondecreasing":s8_keys==sorted(s8_keys),
                          "observed_s8_row_disk":row.hex(),"existing_iof_key":existing_iof},
        "acceptance":{"GEOMETRY_ACCEPTED":"DRY_RUN_COORDINATES_ONLY",
                      "TOPOLOGY_ACCEPTED":"NO",
                      "NAME_LINK_VERIFIED":"EXISTING_EDGE_ONLY",
                      "SEARCH_VERIFIED":"NO","ROUTING_VERIFIED":"NO","HARDWARE_VERIFIED":"NO"},
        "emits_mp0":False
    }


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source",type=Path,required=True)
    ap.add_argument("--preflight",type=Path,required=True)
    ap.add_argument("--names",type=Path,required=True)
    ap.add_argument("--historical-geometry",type=Path,required=True)
    a=ap.parse_args()
    print(json.dumps(plan(a.source,json.loads(a.preflight.read_text()),json.loads(a.names.read_text()),a.historical_geometry),indent=2,ensure_ascii=False))
