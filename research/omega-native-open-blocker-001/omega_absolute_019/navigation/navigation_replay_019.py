#!/usr/bin/env python3
"""Compile held fictional profiles, check exact routes and emit aggregate receipts.

Only unchanged project readers and authors are used. Optional latest route
camera views use the privately supplied, already verified FNT. Nothing writes
images, a medium, or shippable map assets.
"""
from argparse import ArgumentParser
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

BASES={
    18:"d5d0c757b608987c272a46f439a170fe76117e85",
    17:"712d4f60d86d3ce3b36453929fe5386ffc755605",
    16:"ee85fdb6b2f02438f717166de725df54c5fe9ee6",
}
TREE=Path("research/omega-native-open-blocker-001")
HERE=Path(__file__).resolve().parent
CASES={
    "main":("WEST_EVEN","THROUGH_EVEN"),
    "bridge":("WEST_DOOR","EAST_DOOR"),
    "terrace3":("START_DOOR","END_DOOR"),
    "terrace4":("START_DOOR","END_DOOR"),
    "switchback3":("START_DOOR","END_DOOR"),
}


def need(test,message):
    if not test:
        raise ValueError(message)


def rev(repo):
    return subprocess.check_output(("git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"),
                                   text=True,timeout=15).strip()


def context(base18,base17,base16):
    for n,p in zip((18,17,16),(base18,base17,base16),strict=True):
        need(rev(p)==BASES[n],"incorrect protected OMEGA base "+str(n))
    p18=base18/TREE/"omega_absolute_018"
    p17=base17/TREE/"omega_absolute_017"
    dirs=([HERE.parent/"road"]+[p18/d for d in ("road","resources","navigation","integration","atlas")]+
          [p17/d for d in ("road","resources","atlas")])
    sys.path[:0]=[str(d) for d in dirs if str(d) not in sys.path]
    return p18


def case_source(case,base18,base17,p18):
    from mp0_container_018 import source_fixture
    from osm_bridge_018 import parse_osm,reviewed_fictional
    from profile_019 import make_region
    if case=="main":
        return source_fixture(base17)
    if case=="bridge":
        raw=(p18/"road/FICTIONAL-BRIDGES-018.osm").read_bytes()
        conf=json.loads((p18/"road/FICTIONAL-BRIDGES-018.json").read_bytes())
        return reviewed_fictional(parse_osm(raw),conf)[0]
    return make_region(int(case[-1]),case[:-1],base18=base18)[3]


def build_case(case,base18,base17,base16):
    p18=context(base18,base17,base16)
    from mp0_container_018 import compile_profile,read_profile
    from source_domains_018 import setup,PROFILE
    from resource_stages_018 import names,names_read
    from atlas_stages_018 import render
    from fictional_route_018 import run
    from lab_build_018 import encode
    source=case_source(case,base18,base17,p18)
    input18=setup(base17)
    admin=input18["admin"] if case=="main" else dict(scope=PROFILE,cities=["LAB"],corners=[])
    pairs,missing={},[]
    for lay in "AB":
        blob,binding,_=compile_profile(base17,base16,source,lay)
        road=read_profile(blob,binding,base17=base17)
        nm=names_read(road,names(base16,road,admin))
        try:
            fea=render(base16,road,nm,input18["graphics"])
        except ValueError as exc:
            if case!="switchback3" or str(exc)!="no reviewed stable label anchor per RD":
                raise
            missing.append(lay)
            fea=None
        pairs[lay.lower()]=(road,nm,fea)
    report=run(pairs["a"][0],pairs["b"][0])
    return pairs,encode(report),missing


def case_receipt(case,pairs,raw,missing,glyphs=None):
    from route_validation_019 import audit_route
    from route_render_019 import diagnostic_overlay,read_overlay,OVERLAY
    from lab_build_018 import parse,sha
    report=parse(raw)
    checked=audit_route(pairs,report)
    start,end=CASES[case]
    pairs_to_check=[(start,end),(end,start),(start,start)]
    if case=="main":
        pairs_to_check.append(("ORCHARD_EVEN","THROUGH_EVEN"))
    results={}
    for a,b in pairs_to_check:
        row=checked["a"][a,b]["witness"]
        results[a+" / "+b]=dict(status=row["status"],metric=row["clipped_stored_metric_units"],
            physical_rows=row["row_count"],full_edge_length_sum=row["full_edge_length_sum"],
            positive_fea_binding=False)
        if missing:
            continue
        imgs=diagnostic_overlay(pairs,raw,start=a,target=b)
        r=read_overlay(pairs,raw,imgs,start=a,target=b)
        x=results[a+" / "+b]
        x.update(overlay_receipt_sha256=sha(imgs[OVERLAY]),positive_fea_binding=len(imgs)>1,
                 diagnostic_pngs_materialized_in_memory=len(imgs)-1)
        if len(imgs)>1:
            x["base_route_pixels_a_b"]=[r[k]["pixels"] for k in "ab"]
            x["viewports_a"]=r["a"]["viewports"]
        if glyphs is not None and len(imgs)>1:
            other=diagnostic_overlay(pairs,raw,start=a,target=b,glyphs=glyphs)
            rendered=parse(other[OVERLAY])["layouts"]["a"]["viewports"]
            regular=r["a"]["viewports"]
            require=("route_pixels","visible_route_after_markers","endpoint_marker_pixels","endpoint_centers")
            need(all(all(z[f]==v[f] for f in require) for z,v in zip(rendered,regular,strict=True)) and
                 rendered[0]["overlay_sha256"] != regular[0]["overlay_sha256"],
                 "exact FNT modified geometry or did not contribute text")
            x["verified_font_viewports_a"]=rendered
    return dict(physical_parcels=len(pairs["a"][0]["catalog_order"]),
                exact_physical_inputs={k:v[0]["container_sha256"] for k,v in pairs.items()},
                independent_ordered_s8_pairs={k:len(v) for k,v in checked.items()},
                typed_candidate_report_sha256=sha(raw),all_declared_decisions_verified=True,
                detached_FEA_hold=missing,
                results=results)


def altered_regression(pairs, raw):
    from lab_build_018 import encode,parse
    from route_render_019 import diagnostic_overlay,read_overlay
    d=parse(raw)
    answers={}
    start,end=CASES["main"]
    def run_bad(name,doc=None,ps=None,overlay=None,reason=""):
        try:
            if overlay is not None:
                read_overlay(pairs,raw,overlay,start=start,target=end)
            else:
                diagnostic_overlay(pairs if ps is None else ps,
                                   raw if doc is None else encode(doc),start=start,target=end)
        except ValueError as exc:
            need(reason in str(exc),"incorrect first refusal for "+name+": "+str(exc))
            answers[name]=str(exc)
            return
        raise ValueError("mutated candidate accepted: "+name)
    def chosen(doc, a, b):
        return next(w for w in doc["layouts"]["A"]["witnesses"] if
                    (w["source"]["claim"],w["target"]["claim"])==(a,b))
    bad=deepcopy(d)
    chosen(bad,start,end)["source"]["number"]+=2
    run_bad("same_XY_wrong_exact_house",bad,reason="source claim")
    bad=deepcopy(d)
    chosen(bad,start,end)["edge_pieces"][1]["reciprocal_physical_s5"]=None
    run_bad("missing_physical_reciprocal",bad,reason="candidate physical key")
    bad=deepcopy(d)
    chosen(bad,start,end)["edge_pieces"][2]["typed_arrival"][2]+=1
    run_bad("same_XY_wrong_signed_level",bad,reason="signed endpoint")
    bad=deepcopy(d)
    bad["layouts"]["A"]["profile_graph_revision_sha256"]="f"*64
    run_bad("foreign_road_revision",bad,reason="another exact MP0")
    bad=deepcopy(d)
    w=chosen(bad,start,end)
    w["status"]="NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN"
    w.update(edge_pieces=None,row_count=None,clipped_stored_metric_units=None,full_edge_length_sum=None)
    run_bad("false_no_path_hides_real_route",bad,reason="positive path")
    bad=deepcopy(d)
    w=chosen(bad,start,end)
    w["edge_pieces"][1],w["edge_pieces"][2]=w["edge_pieces"][2],w["edge_pieces"][1]
    run_bad("same_rows_wrong_sequence",bad,reason="noncontiguous")
    bad=deepcopy(d)
    chosen(bad,start,end)["edge_pieces"][0]["direction_side"]=True
    run_bad("bool_is_not_direction",bad,reason="nonpermitted direction")
    run_bad("foreign_FEA", ps={**pairs,"a":(*pairs["a"][:2],pairs["b"][2])}, reason="mixed edition")
    images=diagnostic_overlay(pairs,raw,start=start,target=end)
    corrupt=images["ROUTE-A-PAN90.NON_DRIVABLE.png"]
    images["ROUTE-A-PAN90.NON_DRIVABLE.png"]=corrupt[:-1]+b"!"
    run_bad("corrupt_camera_bytes",overlay=images,reason="overlay files")
    return answers


def refuse_cycle(pairs,raw):
    from lab_build_018 import parse
    from route_validation_019 import Readback, audit_candidate, row_report
    road=pairs["a"][0]
    g=Readback(road)
    eb={x[5]:x[0] for x in road["source_declarations"]["edges"]}
    direct=g.arcs[eb[1002],1]
    go=g.arcs[eb[1003],0]
    back=g.arcs[eb[1004],0]
    arc=(direct,go,back)
    w=next(w for w in parse(raw)["layouts"]["A"]["witnesses"] if
           (w["source"]["claim"],w["target"]["claim"])==CASES["terrace3"])
    original=w["edge_pieces"]
    need([z["logical_edge"] for z in original[:3]]==
         [eb[1001],eb[1003],eb[1004]],"expected turn-detour prefix absent")
    injected=[row_report(a,a.begin,a.finish) for a in arc]
    pieces=[*original[:3],*injected,*original[3:]]
    need(all(a["physical_arrival_s4"]==b["physical_departure_s4"] for a,b in zip(pieces,pieces[1:])),
         "control cycle must be physically contiguous")
    try:
        audit_candidate(g,g.anchors[CASES["terrace3"][0]],g.anchors[CASES["terrace3"][1]],pieces,None)
    except ValueError as exc:
        need("repeats a typed interior vertex" in str(exc),"cycle was refused for another reason")
        return dict(physically_contiguous=True,extra_cycle_rows=len(injected),refusal=str(exc))
    raise ValueError("cyclic candidate was accepted")

def main():
    ap=ArgumentParser(description=__doc__)
    for n in (18,17,16):
        ap.add_argument("--base"+str(n),type=Path,required=True)
    ap.add_argument("--font",type=Path,
                    help="explicit private exact 6663-byte input; omit for portable standard receipt")
    ap.add_argument("--case",action="append",choices=CASES,default=[])
    a=ap.parse_args()
    a.base18,a.base17,a.base16=(p.resolve(strict=True) for p in (a.base18,a.base17,a.base16))
    context(a.base18,a.base17,a.base16)
    from lab_build_018 import encode
    font,glyphs=None,None
    if a.font is not None:
        from atlas_scene_017 import font_oracle
        need(a.font.is_file() and a.font.stat().st_size==6663,"exact private 6663-byte font required")
        font,options=font_oracle(a.base16,a.font.read_bytes())
        glyphs=options["glyphs"]
    results,negative,cycle={},{},None
    for name in sorted(set(a.case) or CASES.keys()):
        pairs,raw,missing=build_case(name,a.base18,a.base17,a.base16)
        results[name]=case_receipt(name,pairs,raw,missing,glyphs)
        if name=="main" and a.font is None:
            negative=altered_regression(pairs,raw)
        if name=="terrace3" and a.font is None:
            cycle=refuse_cycle(pairs,raw)
    return dict(schema="omega019-fictional-route-render-replay-v1",release="BLOCKER 001 / NO_GO",
                actual_live_set_destination=False,actual_live_route_calculation=False,
                actual_route_finalization=False,actual_live_atlas=False,physical_validation=False,
                files_for_installation=0,gates_promoted=[],source_bases=BASES,
                graph_route_evaluated_capacity=dict(typed_heads=64,directed_edges=128,anchors=16,
                                                     prefix_iterations_per_policy_per_pair=65536),
                views_are_diagnostic_only=True,raw_private_bytes_in_receipt=False,
                font=font,profiles=results,causal_wrong_candidate_refusals=negative,explicit_physically_contiguous_cycle_refusal=cycle)


if __name__=="__main__":
    try:
        report=main()
        from lab_build_018 import encode
        sys.stdout.buffer.write(encode(report))
    except (OSError,ValueError,TypeError,KeyError,ImportError,subprocess.SubprocessError) as exc:
        print("route replay held:",exc,file=sys.stderr)
        sys.exit(2)
