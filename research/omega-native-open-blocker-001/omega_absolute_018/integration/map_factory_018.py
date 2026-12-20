#!/usr/bin/env python3
"""Build, incrementally rebuild and independently reopen a single held map.

A/B share one fictional source. Physically verified catalog/container and
search resources are ordinary-format *laboratory* bytes. No ISO, device
activation, or claim of live OEM navigation is an output of this CLI.
"""
from __future__ import annotations

from argparse import ArgumentParser
from pathlib import Path
import struct
import subprocess
import sys
import zlib

from lab_build_018 import (Recipe,Store,SCOPE,checkdir,encode,parse,plan,read,
                           read_outputs,require,sha)
from source_domains_018 import DOMAINS,input_of,parse_inputs,seed
import road_stages_018 as rs
import resource_stages_018 as ds

HERE=Path(__file__).resolve().parent
CAMP=HERE.parent
TREE=Path("research/omega-native-open-blocker-001")
PHASE17=TREE/"omega_absolute_017"
BASE17="712d4f60d86d3ce3b36453929fe5386ffc755605"
BASE16="ee85fdb6b2f02438f717166de725df54c5fe9ee6"
MATRIX=TREE/"omega_absolute_008/release-engineering/ACCEPTANCE-008.json"
MATRIX_SHA="02445f3766d6b49f6b1e1408c6c8fecb08bb7935cb3bf027fbc2dc07084dc965"
FORMAL=("MP0","RT","FEA","PDX","RD","CTY","RL","IOF","IL","CT","CL","ZONE.CFG")
LAYOUTS=("a","b")
FINAL="FACTORY-018.json"
CLOSURE="ROLE-CLOSURE-018.json"
FRONTIER={
    "platform":"No independently verified compatible OEM platform reset and live Windows CE.",
    "filesystem":"No same-session live W32A identity, handle and readback of all 6,663 ROM bytes.",
    "storage":"No OEM CDFS mount and Data Manager activation of original resources.",
    "navigation":"No live SetDestination, RouteCalculation, final cost, time or maneuvers.",
    "graphics":"No OEM graphics surface, Atlas frame or CID acceptance.",
    "physical":"No verified stationary hardware test. Release medium is prohibited.",
    "map":"Fictional source only, ZONE.CFG unresolved; unsupported road policies held.",
}


def exact(p,rev):
    p=Path(p).resolve()
    result=subprocess.check_output(("git","--no-replace-objects","-C",str(p),"rev-parse","HEAD"),
                                  text=True,timeout=15).strip()
    require(result==rev,"wrong immutable compiler checkout (expected "+rev[:12]+")")
    return p


def context(base17,base16):
    a,b=exact(base17,BASE17),exact(base16,BASE16)
    dirs=(CAMP/"road",CAMP/"resources",CAMP/"atlas",CAMP/"navigation",a/PHASE17/"road",
          a/PHASE17/"resources",a/PHASE17/"atlas")
    sys.path[:0]=[str(d) for d in dirs if str(d) not in sys.path]
    import atlas_stages_018 as graphics
    return a,b,graphics


def keyname(stage,lay): return stage+"-"+lay


def map_roles(a,road,names,corners,pdx,fea,search,pages_only,graphics):
    g=rs.open_road(a,road)
    n=ds.names_read(g,names)
    proof,d=ds.verify_resources(g,names,corners,pdx,search)
    scene, lineage=graphics.verify(g,n,fea)
    proof["roles"]["FEA"]={"bytes":len(fea["SCENE.NON_DRIVABLE.fealab"]),
                            "sha256":scene["wire_sha256"]}
    if not pages_only:
        proof["roles"]["MP0"]={"bytes":len(road[rs.MAP_FILES[0]]),
                                "sha256":sha(road[rs.MAP_FILES[0]])}
    role_status={k:("built_and_independently_opened_held" if k in proof["roles"] else
                    ("held_raw_pages_only" if pages_only and k=="MP0" else
                     "held_unresolved_not_created")) for k in FORMAL}
    require(set(proof["roles"])==({k for k in FORMAL if role_status[k].startswith("built")}|{"TYP"}),
            "role count does not equal actual outputs")
    pending=[row["record_id"] for row in g["source_coverage"] if not row["status"].endswith("-projected")]
    proof.update({"role_status":role_status,"cartographic_roles_read_back":sum(v.startswith("built")
                        for v in role_status.values()),"companion_typ_read_back":True,
                  "road_revision_sha256":g["revision_sha256"],"edition_sha256":g["edition_sha256"],
                  "geometry_sha256":g.get("geometry_sha256"),
                  "full_ordinary_mp0_container":not pages_only,"native_map_accepted":False,
                  "unrepresented_source_road_records":pending,"scene":scene,
                  "physical_role_bytes":sum(v["bytes"] for v in proof["roles"].values())})
    return proof,g,d,lineage


def assemble(a, all_members, pages_only, graphics):
    per={}; sources={}
    for lay in LAYOUTS:
        get=lambda name:all_members[keyname(name,lay)]
        # get() resolves only already compiled dependency byte snapshots.
        proof,g,d,lineage=map_roles(a,get("mp0"),get("names"),get("corners"),get("pdx"),
                                     get("fea"),None if pages_only else get("search"),pages_only,graphics)
        require(encode(proof)==get("closure")[CLOSURE],"role closure differs from actual generation")
        per[lay]=(proof,g,d,lineage)
        sources[lay]=g["source_declarations"]
    (ap,ag,ad,al),(bp,bg,bd,bl)=(per[k] for k in LAYOUTS)
    require(sources["a"]==sources["b"] and ag["edition_sha256"]!=bg["edition_sha256"]
            and ag["revision_sha256"]!=bg["revision_sha256"] and
            ag["source_coverage"]==bg["source_coverage"] and ag["metrics"]==bg["metrics"],
            "physical editions not bound to identical semantic source")
    def typed(g):
        return {(o["part"],o["edge"]):(o["rd"],o["metric"],o["flags"],
            tuple(tuple(e["typed_xyz"]) for e in o["ends"])) for o in g["owners"]}
    def semantic_corners(d):
        return {i:[(r[0],d["heads"][r[1]]["node"],r[2].decode("ascii")) for r in rows]
                for i,rows in d["corners"].items()}
    require(typed(ag)==typed(bg) and ad["street_names"]==bd["street_names"] and
            ad["cities"]==bd["cities"] and semantic_corners(ad)==semantic_corners(bd),
            "physical order altered source geometry, names, or corner policy")
    fa,fb=al["features"],bl["features"]
    pairs=tuple(zip(fa,fb,strict=True))
    remapped=sum(x["physical_s5_keys"]!=y["physical_s5_keys"] for x,y in pairs)
    require(remapped>0 and ap["scene"]["wire_sha256"]==bp["scene"]["wire_sha256"] and
            all(x["wire"]==y["wire"] for x,y in pairs) and
            [x["sha256"] for x in ap["scene"]["frames"]]==[x["sha256"] for x in bp["scene"]["frames"]],
            "pure physical layout changed actual diagnostic graphic")
    try:
        ds.verify_resources(bg,all_members["names-a"],all_members["corners-a"],all_members["pdx-a"])
    except ValueError:
        pass
    else:
        raise ValueError("foreign resource edition unexpectedly opened as B")
    try:
        graphics.verify(bg,ds.names_read(bg,all_members["names-b"]),all_members["fea-a"])
    except ValueError:
        pass
    else:
        raise ValueError("same-looking FEA crossed edition without exact lineage")
    accept=read(a/MATRIX)
    require(sha(accept)==MATRIX_SHA,"historical criteria matrix changed")
    matrix=parse(accept)
    require(matrix["gate_total"]==31 and len(matrix["gates"])==31 and
            matrix["full_release_gates_confirmed"]==0,"unexpected inherited gate state")
    overlay=None
    if not pages_only:
        pairs={}
        raw=all_members["route"][graphics.ROUTE_PLAN]
        route=parse(raw)
        require(route["release"]==SCOPE and route["gates_promoted"]==[] and
                route["independent_algorithms_agree"],"wrong actual route comparison")
        for lay,(proof,g,d,lineage) in per.items():
            lookup=lambda stage:all_members[keyname(stage,lay)]
            pairs[lay]=(g,ds.names_read(g,lookup("names")),lookup("fea"),d)
        overlays=graphics.read_overlay(pairs,raw,all_members["overlay"])
        overlay={"route_comparison_sha256":sha(raw),"layouts":overlays,
                 "witnesses_per_layout":{k:len(v["witnesses"]) for k,v in route["layouts"].items()},
                 "independent_algorithms_agree":True,"live_route":False}
    receipt={"schema":"omega018-held-incremental-map-v1","status":SCOPE,
             "scope":"laboratory only; never a device map","base_commit":BASE17,"pages_only_control":pages_only,
             "roles":list(FORMAL),"profiles":{k:v[0] for k,v in per.items()},
             "A_FEA_on_B_rejected":True,"A_resources_on_B_rejected":True,
             "S5_lineage_changed_FEA_rows":remapped,"FEA_wire_and_frame_visual_equivalence":True,
             "matrix":{"sha256":MATRIX_SHA,"criteria":31,"historical_gates":17,"new_full":0,
                       "prior_scoped_only":sorted(k for k,v in matrix["gates"].items()
                                                   if v["status"]=="passed_scoped")},
             "lab_route_and_display":overlay,"runtime_blockers":FRONTIER,"live_oem":False,"route_calculation":False,
             "live_atlas":False,"iso_created":False,"gates_promoted":[]}
    return receipt,accept


R17_ROAD=("road/author_road_017.py","road/road_readback_017.py")
R17_RESOURCE=("resources/author_pack_017.py","resources/pack_read_017.py")
R17_FEA=("atlas/atlas_scene_017.py","atlas/scene_read_017.py","atlas/compose_017.py")
R16_GEOMETRY=("omega_absolute_016/road/author_road_016.py","omega_absolute_016/road/road_readback_016.py",
              "omega_absolute_012/resources/s8_layout_012.py","h25_process/numeric_author.py")
R16_RESOURCE=("omega_absolute_016/resources/pdx_read_016.py","omega_absolute_016/resources/author_pdx_016.py",
              "omega_absolute_015/resources/corners_resource_015.py","omega_absolute_014/resources/s8_evidence_014.py",
              "omega_absolute_014/resources/corners_wire_014.py","omega_absolute_010/address-resources/pdx_pack_010.py",
              "omega_absolute_005/pdx_primary_mf5.py","omega_absolute_006/pdx_secondary_mf6.py")
R16_FEA=("omega_absolute_006/fea_tiles_mf6.py","omega_absolute_005/fea_vector_mf5.py")
CURRENT_CORE=("integration/map_factory_018.py","integration/lab_build_018.py","integration/source_domains_018.py")
CURRENT_ROAD=("integration/road_stages_018.py",)
CURRENT_MP0=("road/mp0_container_018.py","road/mp0_read_018.py")
CURRENT_RESOURCE=("integration/resource_stages_018.py",)
CURRENT_SEARCH=("resources/author_search_018.py","resources/search_read_018.py")
CURRENT_FEA=("atlas/atlas_stages_018.py",)


def recipes(a,b,graphics,pages_only):
    captured={}
    def source(local,prior=(),back=(),more=()):
        files=([(CAMP,f,"018/"+f) for f in CURRENT_CORE+local]+
               [(a/PHASE17,f,"017/"+f) for f in prior]+
               [(b/TREE,f,"016/"+f) for f in back]+[(r,f,k) for r,f,k in more])
        out={}
        for base,f,k in files:
            path=base/f
            if path not in captured:
                captured[path]=read(path,1_000_000)
            out[k]=captured[path]
        # Selection is structural (parent graph + source), never a caller text version.
        out["hold-mode.json"]=encode({"pages_only":pages_only})
        return out
    ways=[]
    for lay in LAYOUTS:
        g,m,n,c,p,s,f,k=(keyname(x,lay) for x in ("geometry","mp0","names","corners","pdx","search","fea","closure"))
        rg=source(CURRENT_ROAD,R17_ROAD,R16_GEOMETRY)
        rm=source(CURRENT_ROAD+(() if pages_only else CURRENT_MP0),R17_ROAD,R16_GEOMETRY)
        rr=source(CURRENT_RESOURCE,R17_RESOURCE,R16_RESOURCE)
        rf=source(CURRENT_FEA+CURRENT_RESOURCE,R17_FEA+R17_RESOURCE,R16_FEA,
                  [(b,"research/omega-armageddon/fea/cell_storage.py","016/frozen-fea-cell-writer")])
        rsearch=source(CURRENT_RESOURCE+CURRENT_SEARCH,R17_RESOURCE)
        closure_source=source(CURRENT_RESOURCE+CURRENT_FEA+(() if pages_only else CURRENT_SEARCH),
                              R17_RESOURCE+R17_FEA)
        ways.extend((
            Recipe(g,("roads",),rg,lambda v,lay=lay:rs.geometry(b,input_of(v,"roads"),lay.upper())),
            Recipe(m,(g,"addresses"),rm,lambda v,g=g:rs.pack(a,b,v[g],input_of(v,"addresses"),pages_only=pages_only)),
            Recipe(n,(m,"admin"),rr,lambda v,m=m:ds.names(b,rs.open_road(a,v[m]),input_of(v,"admin"))),
            Recipe(c,(m,n,"admin"),rr,lambda v,m=m,n=n:ds.corners(b,rs.open_road(a,v[m]),v[n],input_of(v,"admin"))),
            Recipe(p,(m,n,"admin","poi"),rr,lambda v,m=m,n=n:ds.pdx(b,rs.open_road(a,v[m]),v[n],
                                                                 input_of(v,"admin"),input_of(v,"poi"))),
            Recipe(f,(m,n,"graphics"),rf,lambda v,m=m,n=n:render(v,m,n)),
        ))
        if not pages_only:
            ways.append(Recipe(s,(m,n),rsearch,lambda v,m=m,n=n:ds.search(rs.open_road(a,v[m]),v[n])))
        deps=(m,n,c,p,f)+(() if pages_only else (s,))
        ways.append(Recipe(k,deps,closure_source,
                           lambda v,m=m,n=n,c=c,p=p,f=f,s=s:close(v,m,n,c,p,f,s)))
    def render(v,m,n):
        rd=rs.open_road(a,v[m])
        return graphics.render(b,rd,ds.names_read(rd,v[n]),input_of(v,"graphics"))
    def close(v,m,n,c,p,f,s):
        proof,*_=map_roles(a,v[m],v[n],v[c],v[p],v[f],None if pages_only else v[s],pages_only,graphics)
        return {CLOSURE:encode(proof)}
    def finish(v):
        receipt,accept=assemble(a,v,pages_only,graphics)
        return {FINAL:encode(receipt),"ACCEPTANCE-008.json":accept}
    if not pages_only:
        def nav(v):
            from fictional_route_018 import run
            return {graphics.ROUTE_PLAN:encode(run(rs.open_road(a,v["mp0-a"]),rs.open_road(a,v["mp0-b"])))}
        def overlay(v):
            q={}
            for lay in LAYOUTS:
                road=rs.open_road(a,v[keyname("mp0",lay)])
                q[lay]=(road,ds.names_read(road,v[keyname("names",lay)]),v[keyname("fea",lay)])
            return graphics.diagnostic_overlay(q,v["route"][graphics.ROUTE_PLAN])
        ways.append(Recipe("route",("mp0-a","mp0-b"),source(("navigation/fictional_route_018.py",)),nav))
        ways.append(Recipe("overlay",("mp0-a","mp0-b","names-a","names-b","fea-a","fea-b","route"),
                           source(CURRENT_FEA,R17_FEA),overlay))
    ways.append(Recipe("factory",tuple(x.name for x in ways if not x.name.startswith("geometry-")),
                       source(CURRENT_FEA+CURRENT_RESOURCE,more=[(a,str(MATRIX),"017/immutable-matrix")]),finish))
    return ways,captured


def reopen(a,graphics,stage_root,record,pages_only):
    files={n:read_outputs(stage_root/n,r["files"]) for n,r in record["stages"].items()
           if not n.startswith("geometry-")}
    require("factory" in files and record["status"]==SCOPE,"missing held factory receipt")
    receipt,accept=assemble(a,files,pages_only,graphics)
    require(files["factory"]=={FINAL:encode(receipt),"ACCEPTANCE-008.json":accept},
            "independent role/graphics readback differs from assembly")
    return receipt


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    p.add_argument("--base17",required=True,type=Path)
    p.add_argument("--base16",required=True,type=Path)
    sub=p.add_subparsers(dest="task",required=True)
    se=sub.add_parser("seed"); se.add_argument("--inputs",required=True,type=Path)
    for opt in ("build","plan","verify","compare","diagnose","release-guard"):
        q=sub.add_parser(opt)
        if opt in ("build","plan"):
            q.add_argument("--inputs",required=True,type=Path)
            q.add_argument("--pages-only",action="store_true",help="legacy no-container diagnostic control")
        if opt in ("build","verify","compare"):
            q.add_argument("--store",required=True,type=Path)
        if opt=="compare":
            q.add_argument("--other",required=True,type=Path)
    a=p.parse_args(argv)
    try:
        base,prior,graphics=context(a.base17,a.base16)
        if a.task=="seed":
            seed(base,a.inputs)
            data={"status":SCOPE,"source_domains":list(DOMAINS)}
        elif a.task in ("plan","build"):
            ways,captured=recipes(base,prior,graphics,a.pages_only)
            inputs=parse_inputs(a.inputs)
            if a.task=="plan":
                ordered,targets=plan(ways,inputs,["factory"])
                data={"status":SCOPE,"targets":targets,"stages":{r.name:list(sorted(r.deps)) for r in ordered}}
            else:
                def verify(path,record):
                    require(all(read(p,1_000_000)==b for p,b in captured.items()),
                            "compiler source changed during held transaction")
                    reopen(base,graphics,path,record,a.pages_only)
                data,_=Store(a.store).build(ways,inputs,["factory"],verify=verify)
        elif a.task in ("verify","compare"):
            generation,root,receipt=Store(a.store,create=False).current()
            declared=parse(read(root/"stages/factory"/FINAL))
            result=reopen(base,graphics,root/"stages",receipt,declared["pages_only_control"])
            data={"generation":generation,"result":result}
            if a.task=="compare":
                other,right,r_other=Store(a.other,create=False).current()
                require(not a.store.samefile(a.other) and generation==other and receipt==r_other,
                        "compare requires two separate matching held snapshots")
                require(encode(result)==encode(reopen(base,graphics,right/"stages",r_other,
                                                     declared["pages_only_control"])),
                        "independent content readback differs")
                files=[Path("MANIFEST.json")]+[Path("stages")/n/f for n,row in sorted(receipt["stages"].items())
                                                 for f in row["files"]]
                count=0
                for name in files:
                    raw=read(root/name)
                    require(raw==read(right/name),"nonidentical clean replay bytes")
                    count+=len(raw)
                data={"generation":generation,"stages":len(receipt["stages"]),"identical_files":len(files),
                      "identical_bytes":count,"master_sha256":sha(read(root/"stages/factory"/FINAL)),
                      "status":SCOPE,"gates_promoted":[]}
        else:
            data={"status":SCOPE,"runtime_blockers":FRONTIER,"new_native_gates":[],
                  "installable_media_permitted":False}
        sys.stdout.buffer.write(encode(data))
        return 3 if a.task=="release-guard" else 0
    except (OSError,ValueError,TypeError,KeyError,IndexError,ImportError,struct.error,zlib.error,
            subprocess.SubprocessError) as exc:
        print("refused: "+str(exc),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
