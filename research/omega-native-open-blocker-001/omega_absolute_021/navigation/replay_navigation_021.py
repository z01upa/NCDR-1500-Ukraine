#!/usr/bin/env python3
"""Reproduce routing, historic differential and diagnostic RGB receipts without media."""
from argparse import ArgumentParser
from collections import Counter
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import struct
import sys
from unittest.mock import patch
import zlib

import route_scale_021 as new

HERE = Path(__file__).resolve().parent
TREE = Path("research/omega-native-open-blocker-001")
HISTORIC = ("main","bridge","terrace2","terrace3","terrace4",
            "switchback2","switchback3","switchback4")
KEYS = ("logical_edge","direction_side","first_offset","last_offset")
START, END = "START_DOOR", "END_DOOR"
SIZES = (12,32,64,96)


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def digest(raw):
    return sha256(raw).hexdigest()


def logic(rows):
    return tuple(tuple(x[k] for k in KEYS) for x in rows)


def historic(history):
    """O18 serialized positive rows AND independently written O19 prefix oracle."""
    h = Path(history)
    b18,b17,b16 = (h/f"r{x}" for x in (18,17,16))
    sys.path.insert(0,str(h/"r19"/TREE/"omega_absolute_019/navigation"))
    from navigation_replay_019 import case_source, context
    p18=context(b18,b17,b16)
    from mp0_container_018 import compile_profile, read_profile
    from route_validation_019 import Readback, search
    from fictional_route_018 import report_layout
    results = {}
    for name in HISTORIC:
        source = case_source(name,b18,b17,p18)
        outcomes=Counter()
        fallbacks=0
        for lay in "AB":
            raw,pin,_=compile_profile(b17,b16,source,lay)
            road=read_profile(raw,pin,base17=b17)
            graph=new.RouteGraph(road)
            old=Readback(road)
            earlier={(r["source"]["claim"],r["target"]["claim"]):r
                     for r in report_layout(road)["witnesses"]}
            for a in graph.anchors:
                for b in graph.anchors:
                    w=graph.route(a,b)
                    ref=earlier[a,b]
                    require((w["status"],w["rows"])==(ref["status"],ref["edge_pieces"]),
                            f"O18 comparison differs: {name}, {lay}, {a}, {b}")
                    best=search(old,old.anchors[a],old.anchors[b],hold=True)
                    answer=(w["clipped_stored_metric_units"],logic(w["rows"])) if w["rows"] is not None else None
                    require(best==answer,f"O19 exhaustive oracle differs: {name}, {lay}, {a}, {b}")
                    outcomes[w["status"]]+=1
                    fallbacks+=sum(k.endswith("simple_fallback") for k in w["work"])
        results[name]=dict(ordered_pairs_total=sum(outcomes.values()),outcomes=dict(outcomes),
                           simple_path_fallbacks=fallbacks,editions=2)
    require(sum(r["ordered_pairs_total"] for r in results.values())==88 and
            sum(results[n]["ordered_pairs_total"] for n in ("main","bridge","terrace3","terrace4","switchback3"))==64,
            "expected historic domain changed")
    return results


def image_readback(blob, width, height):
    data = blob[8:]
    require(blob[:8]==b"\x89PNG\r\n\x1a\n","wrong PNG signature")
    chunks = {}
    while data:
        n=struct.unpack_from(">I",data)[0]
        k, payload=data[4:8],data[8:8+n]
        require(len(data)>=n+12 and k not in chunks and
                zlib.crc32(k+payload)==struct.unpack_from(">I",data,8+n)[0],
                "bad PNG extent, duplicate chunk or CRC")
        chunks[k]=payload
        data=data[12+n:]
    require(tuple(chunks)==(b"IHDR",b"tEXt",b"IDAT",b"IEND") and
            struct.unpack(">IIBBBBB",chunks[b"IHDR"])==(width,height,8,2,0,0,0) and
            chunks[b"IEND"]==b"" and chunks[b"tEXt"]==b"Scope\x00LAB NON-DRIVABLE; not OEM Atlas",
            "diagnostic PNG lost size, scope or expected raster encoding")
    scan=zlib.decompress(chunks[b"IDAT"])
    require(len(scan)==height*(width*3+1),"uncompressed RGB extent changed")
    palette=Counter()
    for start in range(0,len(scan),width*3+1):
        require(scan[start]==0,"unexpected RGB row filter")
        palette.update(scan[i:i+3] for i in range(start+1,start+1+width*3,3))
    result = {name:palette[color] for name,color in (
       ("decoded_paths",b"\x29\xd7\xff"),("source_mark",b"\x86\xf8\x77"),
       ("target_mark",b"\xf9\xba\x61"),("visible_LAB",b"\xff\x9d\x73"),("all_roads",b"\x74\x82\x90"))}
    require(all(result.values()),"invisible path, endpoints, road background, or visible LAB mark")
    return dict(sha256=digest(blob),dimensions=[width,height],pixel_counts=result)


def exact_controls(g, result, b):
    tests={}
    def refused(name, f):
        try:
            f()
        except ValueError:
            tests[name]="refused"
        else:
            raise AssertionError(f"accepted {name}")
    redirected=deepcopy(result)
    redirected["rows"][0]["typed_arrival"][2]+=1
    refused("typed_arrival_same_xy_mutation",lambda:g.check_path(redirected))
    seam=deepcopy(result)
    next(r for r in seam["rows"] if r["reciprocal_physical_s5"] is not None)["reciprocal_physical_s5"]=None
    refused("detached_reciprocal_copy",lambda:g.check_path(seam))
    refused("cannot_use_other_edition",lambda:b.check_path(result))
    reversed_row=deepcopy(result)
    reversed_row["rows"][1]["direction_side"]^=1
    refused("route_wrong_direction",lambda:g.check_path(reversed_row))
    refused("no_path_not_a_raster",lambda:new.diagram_png(g,g.route(END,START)))
    refused("unknown_address",lambda:g.route("NOT_IN_S8",END))
    with patch.object(new,"MAX_STATES",4):
        limited=g.route(START,END)
        require(limited["status"]==new.LIMIT and limited["rows"] is None,
                "work exhaustion incorrectly presented as reachability evidence")
        tests["capacity_returns_distinct_hold"]="pass"
    altered=deepcopy(result)
    altered["native_RouteCalculation"]=True
    refused("native_route_claim",lambda:g.check_path(altered))
    return tests


def compile_cases(baseline):
    sys.path.insert(0,str(HERE.parent/"road"))
    from scale_021 import build
    results={}
    painted=0
    for n in SIZES:
        previous=None
        order=None
        roster={}
        for lay in "AB":
            blob,_,road=build(baseline,n,lay)
            g=new.RouteGraph(road)
            go,back,same,other=(g.route(a,b) for a,b in ((START,END),(END,START),(START,START),(END,END)))
            require(go["status"]==new.FOUND and back["status"]==new.NO_PATH and
                    same["status"]==other["status"]==new.SAME and back["rows"] is None,
                    "causal terrace route direction or exact address identity changed")
            exp_way=[1001,1003,1004,1006]
            for j in range(1,n-1):
                i=1001+j*100
                exp_way.extend((i,i+1,i+5))
            last=1001+(n-1)*100
            exp_way.extend((last,last+1))
            way={e[5]:e[0] for e in road["source_declarations"]["edges"]}
            require([r["logical_edge"] for r in go["rows"]]==[way[i] for i in exp_way] and
                    all(r["direction_side"]==0 for r in go["rows"]) and len(go["rows"])==3*n and
                    go["clipped_stored_metric_units"]==876*n-204 and
                    sum(r["reciprocal_physical_s5"] is not None for r in go["rows"])==n-1,
                    "expected causal branch, seam count, or recorded partial metric changed")
            require(digest(blob)==go["container_sha256"] and g.typed_xy_collisions == 1,
                    "route failed to bind exact encoded MP0 or separated coincident heads")
            views = {str(k):image_readback(new.diagram_png(g,go,width=640,height=640,quarters=k),640,640)
                     for k in (0,1,2,3)}
            require(len({r["sha256"] for r in views.values()})==4,"rotation had no observable effect")
            painted+=4
            signature = (logic(go["rows"]),g.check_path(go),views)
            if lay=="B":
                require(signature==previous and go["container_sha256"] != order[1]["container_sha256"] and
                        any(a["physical_s5"]!=b["physical_s5"] for a,b in zip(go["rows"],order[1]["rows"],strict=True)),
                        "physical permutation failed to preserve logical rows and RGB while changing keys")
            else:
                order=(g,go)
                previous=signature
            roster[lay] = dict(pins={k:go[k] for k in new.ID},rows=len(go["rows"]),
                               clipped_units=go["clipped_stored_metric_units"],
                               directed_arcs=len(g.arcs),typed_heads=len(g.nodes),copied_seams=g.seams,
                               typed_xy_collisions=g.typed_xy_collisions,negative_direction=back["status"],
                               ordered_pair_report_sha256=digest(new.wire(new.report(road))),
                               logical_path_sha256=digest(new.wire(logic(go["rows"]))),
                               views=views,forward_work=go["work"],reverse_work=back["work"])
        results[str(n)]=dict(editions=roster,negative_controls=exact_controls(*order,g))
    return results,painted


def replay(base20, history):
    old=historic(history)
    scale,painted=compile_cases(base20)
    return dict(schema="omega021-route-independent-replay-v1",release=new.NO_GO,scope=new.SCOPE,
                historic_cases=old,ordered_historic_queries=88,scaled_cases=scale,
                ordered_new_queries=4*2*len(scale),diagnostic_rgb_frames_verified=painted,
                native_setdestination=False,native_routefinalization=False,native_routecalculation=False,
                native_atlas=False,physical_test=False,installable=False,media_created=False,
                source_file_sha256=digest((HERE/"route_scale_021.py").read_bytes()),
                gates_promoted=[],
                note="Recorded units only, not metres, ETA or Siemens cost. PNG bytes are not published.")


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("base20",type=Path)
    p.add_argument("history",type=Path,help="directory containing exact r19/r18/r17/r16 checkouts")
    a=p.parse_args()
    sys.stdout.buffer.write(new.wire(replay(a.base20,a.history)))


if __name__=="__main__":
    main()
