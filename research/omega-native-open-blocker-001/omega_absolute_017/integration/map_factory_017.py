#!/usr/bin/env python3
"""Build, reopen and compare one fictional OMEGA017 map; forever NON_DRIVABLE.

The program emits bounded laboratory role bytes and evidence, never an ISO.
Its scope is the shared compiler contract, not the OEM loading contract.
"""
from __future__ import annotations

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent
CAMPAIGN=HERE.parent
ATLAS=CAMPAIGN/"atlas"
ROAD=CAMPAIGN/"road"
RESS=CAMPAIGN/"resources"
NAV=CAMPAIGN/"navigation"
sys.path[:0]=[str(ATLAS),str(ROAD),str(RESS)]
from scene_read_017 import (BASE,TREE,NO_GO,plain,record,encoded,strict,sha,require,hex256,
                             FEA_NAME,LINEAGE_NAME,PROOF_NAME,open_compiled)
from atlas_scene_017 import exact_repo, font_oracle
from compose_017 import compose

SCHEMA="omega017-shared-disabled-map-factory-v1"
MATRIX="ACCEPTANCE-008.json"
MATRIX_AT=Path(TREE)/"omega_absolute_008/release-engineering"/MATRIX
MATRIX_SHA="02445f3766d6b49f6b1e1408c6c8fecb08bb7935cb3bf027fbc2dc07084dc965"
HISTORICAL=17
MEMBER_FIELDS=("installable","native_provider","live_ce","live_w32a","live_data_manager","live_atlas",
               "native_route","physical_acceptance","media_created")
SUMMARY="FULL-CHAIN-017.json"
ROUTE_OVERLAY="ROUTE-DIAGNOSTIC-200000.NON_DRIVABLE.png"
TRANSITIONS={
    "road":[], "resources-A":["road"], "resources-B":["road"],
    "fea-A":["resources-A"], "fea-B":["resources-B"],
    "semantic-path":["fea-A","fea-B"], "mixed-revision-negative":["semantic-path"],
}
ROLE_NAMES=("MP0","FEA","RD","CTY","RT","RL","CT","CL","PDX","IOF","IL","ZONE.CFG")
DEFERRED=("RT","RL","CT","CL","ZONE.CFG")
SUPPORTED_SOURCES=("A","B")
ARTIFACTS={"FEA":FEA_NAME,"RD":"RD.NON_DRIVABLE.logical","CTY":"CTY.NON_DRIVABLE.logical",
           "PDX":"PDX.NON_DRIVABLE.zip1","IOF":"IOF.NON_DRIVABLE.zip1","IL":"IL.NON_DRIVABLE.zip1"}
RUNTIME_BLOCKERS={
    "live_OEM_session":"missing independently verified unchanged OEM platform reset and scheduler context",
    "W32A_FILESYSTEM":"no live registration/descriptor with 64/full 6,663-byte origin and reopen",
    "Data_Manager":"no live OEM mount and resource-set activation",
    "RouteCalculation":"no live destination request or provider-backed final cost, maneuvers, distance or time",
    "Atlas_CID":"no verified stock surface, graphics service, or device frame",
    "physical_acceptance":"no stationary accepted device test; no ISO may be emitted",
    "road_policy":"fictional graph retains unrepresented source semantics; never policy-complete",
    "resource_coverage":"no full MP0 container or missing RT/RL/CT/CL/ZONE.CFG roles",
}
PINNED=Path(TREE)/"omega_absolute_016/SHA256-MANIFEST.json"
PINNED_SHA="907cb731f26af07572c8e93551ecafde133149597ad35e197cfaefd9849145b2"


def ordinary_dir(p):
    return p.is_dir() and not p.is_symlink()


def inventory(root):
    require(ordinary_dir(root),"expected actual held directory")
    rows={}
    for f in sorted(root.rglob("*")):
        rel=f.relative_to(root)
        require(all(part not in (".","..") and part.isascii() and
                    all(c.isalnum() or c in ".-_" for c in part) for part in rel.parts) and not f.is_symlink(),
                "unsafe member path")
        if f.is_dir():
            continue
        require(f.suffix.lower() not in (".iso",".img",".exe",".dll",".iso9660"),
                "installable/stock executable output forbidden")
        rows[rel.as_posix()]=record(plain(f,2_000_000))
        require(len(rows) <= 500, "too many scope artifacts")
    return rows


def canonical_matrix(repo):
    b=plain(repo/MATRIX_AT)
    require(sha(b)==MATRIX_SHA,"immutable acceptance matrix drift")
    r=strict(b)
    scoped=sorted(k for k,v in r["gates"].items() if v["status"]=="passed_scoped")
    require(r["gate_total"]==31 and len(r["gates"])==31 and r["full_release_gates_confirmed"]==0,
            "invalid inherited acceptance state")
    prior=plain(repo/PINNED)
    require(sha(prior)==PINNED_SHA,"wrong OMEGA 016 manifest")
    return b, {"matrix_sha256":MATRIX_SHA,"criteria":31,"historical":HISTORICAL,
               "prior_scoped_only":scoped,"new_full":0,"gates_promoted":[]}


def blocked(obj):
    require(isinstance(obj,dict),"expected object from actual runnable stage")
    for k in MEMBER_FIELDS:
        require(k not in obj or obj[k] is False,"stage claims a live result: "+k)
    for k in ("gates_promoted","new_gates_promoted","accepted_gates"):
        require(k not in obj or obj[k]==[], "stage claims gate promotion")
    for k in ("release","status"):
        require(k not in obj or obj[k]==NO_GO,"stage escaped NO_GO")
    return obj


def call(script,args):
    require(script.is_file() and not script.is_symlink(),"missing held compiler source")
    p=subprocess.run([sys.executable,"-B",str(script),*map(str,args)],cwd=script.parent,
                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False,timeout=900)
    require(p.returncode==0,"held compiler stopped: "+script.name+": "+p.stderr[-1600:].decode(errors="replace"))
    return blocked(strict(p.stdout)), p.stdout


def emit_json(path,obj):
    path.write_bytes(encoded(obj))


def role_report():
    return {k:(("bounded raw parcel pages; no accepted MP0 container" if k=="MP0" else
               "actual disabled experimental layer/role, not OEM accepted") if k not in DEFERRED else
               "held missing; not created or treated as optional") for k in ROLE_NAMES}


def clear_new(path):
    require(path.name.endswith(".NON_DRIVABLE") and ordinary_dir(path.parent)
            and not path.exists() and not path.is_symlink(), "expected fresh non-installable output directory")


def cross_roles(road,pack,scene):
    for k in ("edition_sha256","revision_sha256"):
        require(hex256(road[k]) and road[k]==pack[k],"role identifier split")
    require(scene["edition_sha256"]==road["edition_sha256"]
            and scene["road_revision_sha256"]==road["revision_sha256"],"mixed FEA revision")
    s5 = {r["s5_key"]:r for r in road["owners"]}
    require(s5 and len(s5)==len(road["owners"]) and set(pack["edges"])==set(s5),
            "resource pack is not keyed by exact page ownership")
    for k,v in pack["edges"].items():
        require((v["edge"],v["rd"],v["street_id"])==(s5[k]["edge"],s5[k]["rd"],s5[k]["street_id"]),
                "RD/signed physical occurrence binding differs")
    return {"edition_sha256":road["edition_sha256"],"road_revision_sha256":road["revision_sha256"],
            "physical_s5":len(s5),"address_named_s7_owners":len(pack["edges"]),
            "road_names":len(pack["street_names"]),"address_s8_read_back":len(pack["s8"]),
            "fea_logical_edges":scene["source_logical_edges"],"fea_titles":scene["type195_titles"],
            "all_scene_lineage_matches_typed_S7":True,
            "live_native_map":False}


def build_variant(repo,work,which,opts):
    from road_readback_017 import open_layout
    from pack_read_017 import read_pack
    r=work/"road.NON_DRIVABLE"/which
    dest=work/"profiles"/which
    dest.mkdir(mode=0o700)
    pack_dir=dest/"map.NON_DRIVABLE"
    scene_dir=dest/"display.NON_DRIVABLE"
    normal=["--repo",repo,"--road-layout",r]
    aux=["--modules",opts.modules] if opts.modules else []
    if opts.original:
        aux += ["--original",opts.original]
    pack_proof,ps=call(RESS/"author_pack_017.py",[ *normal,"--output",pack_dir,*aux])
    (dest/"RESOURCE-STDOUT.json").write_bytes(ps)
    render_proof,gs=call(ATLAS/"atlas_scene_017.py",[*normal,"--resource-pack",pack_dir,
                                                     "--output",scene_dir,
                                                     *(["--font",opts.font] if opts.font else [])])
    (dest/"FEA-STDOUT.json").write_bytes(gs)
    road=open_layout(r)
    pack=read_pack(r,pack_dir,road=road,expected_edition=road["edition_sha256"])
    scene,lineage,_=open_compiled(scene_dir,road=road,pack=pack)
    require(scene==render_proof,"compiler stdout not the actual frame transaction receipt")
    for alias in ("receipt","release","status"):
        if alias in pack_proof and alias in pack:
            require(pack[alias]==pack_proof[alias],"resource producer and reader disagree")
    require(set(ARTIFACTS.values())-{FEA_NAME} <= {p.name for p in pack_dir.iterdir()},
            "physical role bytes missing")
    result=cross_roles(road,pack,scene)
    result["scope"]="common internal lab edition binds actual address and graphic artifacts"
    result["roles"]=role_report()
    emit_json(dest/"EDITION-CLOSURE-017.json",result)
    return road,pack,scene,lineage, result


def observed_rejection(fn):
    # A known invalid handoff is read only by our independent host readers.
    # Do not debug invalid input in an OEM runtime or send mutated hardware bytes.
    try:
        fn()
    except ValueError:
        return True
    raise ValueError("incompatible physical revision was accepted")


def controls(work,variants):
    from pack_read_017 import read_pack
    a,b = (variants[i] for i in SUPPORTED_SOURCES)
    ad,bd = (work/"profiles"/i for i in SUPPORTED_SOURCES)
    road_a,p_a,s_a,l_a,a_doc=a
    road_b,p_b,s_b,l_b,b_doc=b
    ar,br = (work/"road.NON_DRIVABLE"/i for i in SUPPORTED_SOURCES)
    p1,p2=ad/"map.NON_DRIVABLE",bd/"map.NON_DRIVABLE"
    s1,s2=ad/"display.NON_DRIVABLE",bd/"display.NON_DRIVABLE"
    require(road_a["edition_sha256"]!=road_b["edition_sha256"]
            and road_a["revision_sha256"]!=road_b["revision_sha256"],"layout should change physical revision")
    s5_changes=sum(row["physical_s5_keys"]!=other["physical_s5_keys"]
                   for row,other in zip(l_a["features"],l_b["features"],strict=True))
    require(s5_changes>0 and all(row["wire"]==other["wire"]
                   for row,other in zip(l_a["features"],l_b["features"],strict=True)),
            "layout should not alter decoded FEA geometry")
    f1,f2=plain(s1/FEA_NAME),plain(s2/FEA_NAME)
    require(f1==f2 and all(plain(s1/f["file"])==plain(s2/f["file"]) for f in s_a["frame_proofs"]),
            "visual geometry invariant under pure S5/S4 index permutation")
    expected_invariant_names=p_a["street_names"]==p_b["street_names"]
    require(expected_invariant_names,"names changed with physical layout")
    return {"same_fea_and_rendered_frames":True,"same_reviewed_names":True,
            "changed_FEA_S5_lineage_rows":s5_changes,"fea_sha256":sha(f1),
            "A_address_pack_on_B_refused":observed_rejection(lambda:read_pack(br,p1,road=road_b)),
            "B_address_pack_on_A_refused":observed_rejection(lambda:read_pack(ar,p2,road=road_a)),
            "A_scene_sidecar_on_B_refused":observed_rejection(lambda:open_compiled(s1,road=road_b,pack=p_b)),
            "B_scene_sidecar_on_A_refused":observed_rejection(lambda:open_compiled(s2,road=road_a,pack=p_a)),
            "A_edition_as_B_requested_pin_refused":observed_rejection(
                lambda:read_pack(br,p2,road=road_b,expected_edition=road_a["edition_sha256"])),
            "no_native_or_install_credit":True}


def station(starts,ends,offset,length):
    """Exact rational partial-distance oracle over straight S5 geometry."""
    require(type(offset) is int and type(length) is int and 0<=offset<=length and length>0,
            "invalid straight metric clipping interval")
    return tuple(round(Fraction(x*length+(y-x)*offset,length)) for x,y in zip(starts,ends,strict=True))


def join_diagnostic_route(work, variants, repo, font=None):
    # Read the other lane's real computation, not a copied receipt.
    report, raw = call(NAV/"fictional_address_route_017.py",
                       ["--repo",repo,"--transaction",work/"road.NON_DRIVABLE"])
    require(report["schema"]=="omega017-lab-address-partial-route-v1" and
            report["route_calculation_live"] is False and report["native_provider"] is False and
            report["route_finalization_complete"] is False and
            report["logical_path_and_clipping_invariant_across_distinct_physical_layouts"] is True
            and set(report["layouts"])==set(variants),"wrong local diagnostic route proof")
    (work/"ROUTE-STDOUT.json").write_bytes(raw)
    out={}
    _,glyph_args=font_oracle(repo,plain(font) if font else None)
    for layout,(road,pack,scene,lineage,_) in variants.items():
        p=report["layouts"][layout]
        require(p["immutable_revision_sha256"]==road["revision_sha256"]
                and p["road_physical_graph_sha256"]==road["revision_sha256"]
                and p["common_disabled_edition_sha256"]==scene["edition_sha256"],
                "route ownership is from a different physical layout")
        fresh=[r for r in lineage["features"] if r["wire"][0]==3 and r["wire"][3]==190]
        p_areas=[]
        points=[]
        listed=[item for cat in pack["pdx"]["categories"].values()
                for book in cat[-2:] for _,records in book for item in records]
        for e in (p["source_address"],p["target_address"]):
            claim,number,side,owner,offset=e
            row=pack["s8"].get((owner,side,number))
            require(row and row["claim"]==claim and row["offset"]==offset and
                    any(q[2]==number and q[8]==owner and list(q[6:8])==list(row["xy"]) for q in listed),
                    "route endpoint departed from actual PDX/S8 address side, name or position")
            points.append(tuple(row["xy"]))
            p_areas.append({"claim":claim,"house_number":number,"s5_key":owner,
                            "side":side,"offset":offset,"rd":row["rd"]})
        owners={v["s5_key"]:v for v in road["owners"]}
        pieces=p["edge_pieces"]
        require([x["logical_edge"] for x in pieces]==p["logical_path"] and len(pieces)>=3,
                "incomplete route row sequence")
        strokes=[]; prior=None
        for piece in pieces:
            key,other=piece["physical_owner_key"],piece["receiving_replica_key"]
            row=owners[key]
            tag=piece["logical_edge"]
            direction=piece["direction_side"]
            require(direction in (0,1) and type(direction) is int,"missing route orientation")
            a,b=(tuple(row["ends"][i]["typed_xyz"]) for i in (direction,1-direction))
            require(a==tuple(piece["typed_departure"]) and b==tuple(piece["typed_arrival"])
                    and (prior is None or prior==a),"route sequence is not connected at signed endpoint")
            prior=b
            require(row["edge"]==tag and row["metric"]==piece["stored_full_edge_units"]
                    and 0<=piece["first_offset"]<piece["last_offset"]<=row["metric"]
                    and piece["last_offset"]-piece["first_offset"]==piece["clipped_piece_units"]
                    and road["peers"].get(key)==other and
                    any(r["edge"]==tag and key in r["physical_s5_keys"]
                        and (other is None or other in r["physical_s5_keys"]) for r in fresh),
                    "ordered path doesn't match the consumed FEA/MP0 typed physical rows")
            strokes.append(tuple(station(a[:2],b[:2],piece[k],row["metric"])
                                 for k in ("first_offset","last_offset")))
        require(strokes[0][0]==points[0] and strokes[-1][1]==points[-1] and
                all(x[1]==y[0] for x,y in zip(strokes,strokes[1:])),"partial route drift from attested S8 endpoints")
        dest=work/"profiles"/layout
        _,_,features=open_compiled(dest/"display.NON_DRIVABLE",road=road,pack=pack)
        camera=next(q for q in scene["frame_proofs"] if q["scale"]==200000 and q["turn_degrees"]==0)
        png,view=compose(features,scale=200000,turn=0,center=tuple(camera["camera"]),
                         extent=camera["preview_extent"],route_strokes=strokes,**glyph_args)
        require(view["road_pixels"]==camera["road_pixels"] and view["text_pixels"]==camera["text_pixels"]
                and view["route_pixels"]>0 and view["endpoint_marker_pixels"]==10,
                "route overlay changed base rendering or missed S8 endpoints")
        (dest/ROUTE_OVERLAY).write_bytes(png)
        total=sum(x["clipped_piece_units"] for x in pieces)
        require(total==p["total_clipped_stored_metric_units"],"clipped route metric disagreement")
        out[layout]={"source_target_attested_S8_and_PDX":p_areas,
                    "ordered_route_edge_ids":p["logical_path"],
                    "drawn_route_edge_owners":len(pieces),
                    "metric_length_units":total,"independent_route_sha256":p["independent_result_sha256"],
                    "private_preview":record(png),"route_overlay_pixels":view["route_pixels"],
                    "attested_endpoint_marker_pixels":view["endpoint_marker_pixels"]}
    require(out["A"]["ordered_route_edge_ids"]==out["B"]["ordered_route_edge_ids"] and
            out["A"]["metric_length_units"]==out["B"]["metric_length_units"] and
            plain(work/"profiles/A"/ROUTE_OVERLAY)==plain(work/"profiles/B"/ROUTE_OVERLAY),
            "common semantic route changed under order permutation")
    result=dict(host_comparison_only=True,native_route=False,release=NO_GO,source_sha256=sha(raw),layouts=out)
    emit_json(work/"ROUTE-SCENE-S8-JOIN-017.json",result)
    return result


def do_build(work,opts):
    repo=opts.repo.resolve(strict=True)
    exact_repo(repo)
    b, matrix=canonical_matrix(repo)
    work.mkdir(mode=0o700)
    (work/MATRIX).write_bytes(b)
    (work/"profiles").mkdir(mode=0o700)
    x,xraw=call(ROAD/"author_road_017.py",["--repo",repo,"--output",work/"road.NON_DRIVABLE",
                                             *(["--modules",opts.modules] if opts.modules else [])])
    (work/"ROAD-STDOUT.json").write_bytes(xraw)
    with ThreadPoolExecutor(max_workers=opts.jobs) as pool:
        fut={v:pool.submit(build_variant,repo,work,v,opts) for v in SUPPORTED_SOURCES}
        variants={v:fut[v].result() for v in SUPPORTED_SOURCES}
    route=join_diagnostic_route(work,variants,repo,opts.font)
    real=controls(work,variants)
    emit_json(work/"MIXED-REVISIONS-017.json",real)
    doc={"schema":SCHEMA,"release":NO_GO,"base_commit":BASE,**{k:False for k in MEMBER_FIELDS},
         "acceptance":matrix,"role_status":role_report(),"dag":TRANSITIONS,
         "edition_closure":{k:v[-1] for k,v in variants.items()},
         "controls":real,"shared_route_and_scene":route,"remaining_blockers":RUNTIME_BLOCKERS}
    doc["inventory"]=inventory(work)
    emit_json(work/SUMMARY,doc)
    return doc


def inspect(out):
    require(ordinary_dir(out) and out.name.endswith(".NON_DRIVABLE"),"not a held factory directory")
    raw=plain(out/SUMMARY)
    d=blocked(strict(raw))
    require(d["schema"]==SCHEMA and d["base_commit"]==BASE and d["release"]==NO_GO
            and all(d[k] is False for k in MEMBER_FIELDS) and d["acceptance"]["new_full"]==0
            and sha(plain(out/MATRIX))==MATRIX_SHA and d["dag"]==TRANSITIONS,
            "not a verified factory output")
    data=inventory(out)
    del data[SUMMARY]
    require(data==d["inventory"],"outside exact role receipt (changed/additional/member missing)")
    return d,raw


def compare(a,b):
    require(not a.samefile(b),"compare independent output directories")
    p,praw=inspect(a); q,qraw=inspect(b)
    require(praw==qraw and p==q, "structured replay differs")
    matched=set()
    totals=0
    for name in p["inventory"]|{SUMMARY:None}:
        x,y=plain(a/name,2_000_000),plain(b/name,2_000_000)
        require(x==y,"non-identical replay bytes: "+name)
        matched.add(name)
        totals+=len(x)
    return {"schema":SCHEMA,"release":NO_GO,"identical_files":len(matched),
            "identical_bytes":totals,"stage_count":len(p["dag"]),"master_sha256":sha(praw),
            "editions":{v:a["edition_sha256"] for v,a in p["edition_closure"].items()},
            "gates_promoted":[]}


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("run","compare","verify","inspect","diagnose","plan","release-guard"))
    for key in ("repo","output","other","modules","original","font"):
        p.add_argument("--"+key,type=Path)
    p.add_argument("--jobs",type=int,choices=(1,2),default=1)
    a=p.parse_args(argv)
    try:
        if a.action=="release-guard":
            sys.stdout.buffer.write(encoded({"release":NO_GO,**{k:False for k in MEMBER_FIELDS}}))
            return 3
        if a.action=="plan":
            out={"release":NO_GO,"dag":TRANSITIONS,"roles":role_report(),"used_inputs":
                  ["exact-base","synthetic schema","optional licensed isolated normal code/ROM font"]}
        elif a.action=="diagnose":
            out={"release":NO_GO,"remaining_blockers":RUNTIME_BLOCKERS}
        elif a.action=="inspect":
            require(a.output is not None,"provide --output")
            out=inspect(a.output)[0]
        elif a.action=="compare":
            require(a.output is not None and a.other is not None,"provide two held directories")
            out=compare(a.output,a.other)
        else:
            require(a.repo is not None and a.output is not None and (a.modules or not a.original),
                    "provide --repo/--output; --original requires --modules")
            a.output=a.output.absolute()
            for k in ("repo","modules","original","font"):
                if getattr(a,k) is not None:
                    setattr(a,k,getattr(a,k).absolute())
            if a.action=="run":
                clear_new(a.output)
            else:
                inspect(a.output)
            with TemporaryDirectory(dir=a.output.parent,prefix=".map017-") as d:
                work=Path(d)/"build.NON_DRIVABLE"
                out=do_build(work,a)
                if a.action=="run":
                    clear_new(a.output)
                    work.rename(a.output)
                else:
                    out=compare(a.output,work)
        sys.stdout.buffer.write(encoded(out))
        return 0
    except (OSError,ValueError,TypeError,KeyError,ImportError,subprocess.SubprocessError) as e:
        print("OMEGA 017 HOLD: "+str(e),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
