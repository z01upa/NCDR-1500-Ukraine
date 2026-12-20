#!/usr/bin/env python3
"""MAP FACTORY v1.0 LAB: versioned, strictly NON_DRIVABLE multiprofile compiler."""
from argparse import ArgumentParser
from contextlib import ExitStack
from dataclasses import replace
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import zlib

HEADS=("d5d0c757b608987c272a46f439a170fe76117e85",
       "712d4f60d86d3ce3b36453929fe5386ffc755605",
       "ee85fdb6b2f02438f717166de725df54c5fe9ee6")
TREE=Path("research/omega-native-open-blocker-001")
HERE=Path(__file__).resolve().parent
VERSION="1.0.0-LAB"
SCHEMA="omega019-lab-region-profile-v1"
FINAL="MAP-FACTORY-V1-LAB.json"
VERIFY="ARCHIVE-018-ACCEPTANCE.json"
REGPACK="REGIONAL-RESOURCE-PROOF-019.json"
ROUTE_PATTERN=re.compile(r"[A-Z][A-Z0-9_]{0,47}\Z")
PROFILE_ID=re.compile(r"[a-z][a-z0-9-]{0,46}\Z")
REGION_SCOPE="authored-fictional-not-for-driving"

def exact(p,ref):
    p=Path(p).resolve(strict=True)
    have=subprocess.check_output(("git","--no-replace-objects","-C",str(p),"rev-parse","HEAD"),text=True,timeout=15)
    if have.strip()!=ref:
        raise ValueError("compiler checkout needs exact "+ref)
    subprocess.run(("git","--no-replace-objects","-C",str(p),"diff","--quiet","HEAD","--"),check=True,timeout=30)
    return p


def boot(r18,r17,r16):
    a,b,c=(exact(p,h) for p,h in zip((r18,r17,r16),HEADS,strict=True))
    p18=a/TREE/"omega_absolute_018"
    # 019 can add libraries, never shadow frozen writer and reader modules by name.
    for d in (p18/"integration",p18/"road",p18/"resources",p18/"navigation",p18/"atlas",
              HERE.parent/"road",HERE.parent/"resources",HERE.parent/"navigation",
              b/TREE/"omega_absolute_017/road",b/TREE/"omega_absolute_017/resources",
              b/TREE/"omega_absolute_017/atlas"):
        if str(d) not in sys.path:
            sys.path.append(str(d))
    import map_factory_018 as old
    _,_,graphics=old.context(b,c)
    return a,b,c,old,graphics


def profile(raw,T):
    v=T.parse(raw)
    T.require(type(v) is dict and set(v)=={"schema","version","scope","id","recipe","start","target"}
              and v["schema"]==SCHEMA and v["version"]==1 and v["scope"]==REGION_SCOPE
              and isinstance(v["id"],str) and PROFILE_ID.fullmatch(v["id"])
              and v["recipe"] in ("historical-018", "regional-019")
              and all(isinstance(v[k],str) and ROUTE_PATTERN.fullmatch(v[k]) for k in ("start","target"))
              and v["start"]!=v["target"],"invalid or non-laboratory region profile")
    return v


def read_bundle(path,T):
    from source_domains_018 import DOMAINS
    import lab_build_018 as L
    path=Path(path)
    L.checkdir(path)
    want={n+".json" for n in (*DOMAINS,"region")}
    L.require({p.name for p in path.iterdir()}==want,"expected six separate LAB input domains")
    inputs={name:L.read(path/(name+".json"),2_000_000) for name in (*DOMAINS,"region")}
    return inputs,profile(inputs["region"],T)


def split_road(road_doc, a):
    if "reviewed_osm" in road_doc:
        from lab_build_018 import require
        require(set(road_doc)=={"reviewed_osm","declaration","projector"}
                and type(road_doc["reviewed_osm"]) is str
                and road_doc["projector"] in ("indexed-018","neutral-019"),"invalid OSM import envelope")
        raw=road_doc["reviewed_osm"].encode("utf-8")
        if road_doc["projector"]=="indexed-018":
            from osm_bridge_018 import parse_osm,reviewed_fictional
            source,_=reviewed_fictional(parse_osm(raw),road_doc["declaration"])
        else:
            from profile_019 import project_region
            _,source=project_region(raw,road_doc["declaration"])
        return {k:v for k,v in source.items() if k!="address_claims"}
    return road_doc


def init_inputs(ctx,path,template,parcels):
    a,b,_,T,_=ctx
    from source_domains_018 import setup,PROFILE
    from lab_build_018 import checkdir,fresh,write
    path=Path(path)
    checkdir(path.parent)
    fresh(path)
    rg={"schema":SCHEMA,"version":1,"scope":REGION_SCOPE,"id":template,"recipe":"historical-018",
        "start":"WEST_EVEN","target":"THROUGH_EVEN"}
    if template=="classic":
        T.require(parcels is None,"--parcels applies only to generated templates")
        doc=setup(b)
    else:
        rg.update(recipe="regional-019")
        if template=="bridges":
            T.require(parcels is None,"BRIDGES has its exact two-parcel reviewed declaration")
            from osm_bridge_018 import parse_osm,reviewed_fictional
            src=a/TREE/"omega_absolute_018/road"
            osm=T.read(src/"FICTIONAL-BRIDGES-018.osm")
            declaration=T.parse(T.read(src/"FICTIONAL-BRIDGES-018.json"))
            source,_=reviewed_fictional(parse_osm(osm),declaration)
            projector="indexed-018"
            rg.update(start="WEST_DOOR",target="EAST_DOOR")
        else:
            from profile_019 import make_region
            n=3 if parcels is None else parcels
            T.require(2<=n<=4,"factory graph with all-pairs routing bounded to 2–4 partitions")
            osm,declaration,_,source=make_region(n,template)
            projector="neutral-019"
            rg.update(id=f"{template}-{n}",start="START_DOOR",target="END_DOOR")
        admin={"scope":REGION_SCOPE,"attestation":"fixture-declared"}
        poi={"scope":REGION_SCOPE,"attestation":"typed-s8-fixture"}
        if template!="bridges":
            admin["reviewed_variant"]=template
        doc={"roads":{"reviewed_osm":osm.decode("utf-8"),"declaration":declaration,"projector":projector},
             "addresses":{"scope":PROFILE,"claims":source["address_claims"]},
             "admin":admin,
             "poi":poi,
             "graphics":{"scope":PROFILE,"label_policy":"full-name"}}
    doc["region"]=rg
    path.mkdir(mode=0o700)
    for k,v in doc.items():
        write(path/(k+".json"),T.encode(v))
    return rg


def resources_module():
    import region_pack_019 as m
    return m


def pack_filename(role):
    return f"{role}.NON_DRIVABLE."+("logical" if role=="RD" else "zip1")


def pack_wires(files,T):
    T.require(REGPACK in files,"missing regional role proof")
    proof=T.parse(files[REGPACK])
    roles=proof["members"]
    T.require(type(roles) is list and len(roles)==len(set(roles)) and
              set(roles)<=(set(T.FORMAL)-{"MP0","FEA","ZONE.CFG"})|{"TYP"},
              "regional receipt lists unsupported or unsafe roles")
    T.require(set(files)=={REGPACK}|{pack_filename(x) for x in roles},
              "regional receipt does not cover exact wire members")
    return proof["spec"],{x:files[pack_filename(x)] for x in roles},proof["receipt"]


def semantic(road):
    return sorted((x["part"],x["edge"],x["rd"],x["metric"],x["flags"],
                  tuple(tuple(z["typed_xyz"]) for z in x["ends"])) for x in road["owners"])


def blocks(road):
    return [x["record_id"] for x in road["source_coverage"] if not x["status"].endswith("-projected")]


def attested_regional_spec(region,road,admin,poi,T):
    plain_admin={"scope":REGION_SCOPE,"attestation":"fixture-declared"}
    plain_poi={"scope":REGION_SCOPE,"attestation":"typed-s8-fixture"}
    m=resources_module()
    if region["id"]=="bridges":
        T.require(admin==plain_admin and poi==plain_poi,"unreviewed BRIDGES civic component source")
        return m.bridge_spec(road)
    if isinstance(admin,dict) and "reviewed_variant" in admin:
        variant=admin["reviewed_variant"]
        T.require(admin=={**plain_admin,"reviewed_variant":variant}
                  and variant in ("terrace","switchback") and region["id"].startswith(variant+"-"),
                  "unreviewed generated locality/corner binding")
        spec=m.terrace_spec(road,variant=variant)
        T.require(poi==plain_poi or (type(poi) is dict and set(poi)==set(plain_poi)|{"categories"}
                                     and all(poi.get(k)==v for k,v in plain_poi.items())),
                  "unreviewed generated POI record")
        if "categories" in poi:
            spec={**spec,"catalogs":poi["categories"]}
        return spec
    T.require(type(admin) is dict and all(admin.get(k)==v for k,v in plain_admin.items()) and
              set(admin)==set(plain_admin)|{"localities","street_locality","canonical_names"} and
              type(poi) is dict and all(poi.get(k)==v for k,v in plain_poi.items()) and
              set(poi)==set(plain_poi)|{"bounds","categories"},
              "unreviewed regional admin/POI fields; explicit fixture contract only")
    return m.fictional_spec(road,admin["localities"],admin["street_locality"],admin["canonical_names"],
                            bounds=poi["bounds"],categories=poi["categories"])


def overlay_inputs(ctx,all_members,region,*,verify_pack=True):
    _,a,_,T,_=ctx
    pairs={}
    for lay in T.LAYOUTS:
        def get(key):
            return all_members[T.keyname(key,lay)]
        road=T.rs.open_road(a,get("mp0"))
        if region["recipe"]=="historical-018":
            names=T.ds.names_read(road,get("names"))
            decoded=None
            if verify_pack:
                _,decoded=T.ds.verify_resources(road,get("names"),get("corners"),get("pdx"),get("search"))
        else:
            spec,wires,receipt=pack_wires(get("pack"),T)
            decoded=None
            if verify_pack:
                decoded,actual=resources_module().read_pack(road,spec,wires)
                T.require(T.encode(actual)==T.encode(receipt),"regional resources failed independent reopen")
            names=resources_module().names_view(road,spec,wires)
        pairs[lay]=(road,names,get("fea"),decoded)
    return pairs


def acceptance(a,T):
    raw=T.read(a/T.MATRIX)
    T.require(T.sha(raw)==T.MATRIX_SHA,"modified historical acceptance matrix")
    v=T.parse(raw)
    T.require(v["gate_total"]==31 and len(v["gates"])==31 and v["full_release_gates_confirmed"]==0,
              "unexpected historical gate state")
    return raw,{"sha256":T.MATRIX_SHA,"criteria":31,"historical_gates":17,"new_full":0,
                "prior_scoped_only":sorted(k for k,p in v["gates"].items() if p["status"]=="passed_scoped")}


def check_mixed(f, require):
    try:
        f()
    except ValueError:
        return True
    require(False,"foreign resource edition erroneously reopened")


def assemble(ctx,all_members,region,region_raw):
    import route_render_019 as render
    a,b,_,T,graphics=ctx
    pairs=overlay_inputs(ctx,all_members,region)
    result={}; origins={}
    for lay,(road,names,fea,_) in pairs.items():
        lookup=lambda key:all_members[T.keyname(key,lay)]
        if region["recipe"]=="historical-018":
            proof,g,_,lineage=T.map_roles(b,lookup("mp0"),lookup("names"),lookup("corners"),lookup("pdx"),
                                          fea,lookup("search"),False,graphics)
            T.require(T.encode(proof)==lookup("closure")[T.CLOSURE],"legacy role closure changed")
        else:
            scene,lineage=graphics.verify(road,names,fea)
            _,wires,_=pack_wires(lookup("pack"),T)
            roles={k:{"bytes":len(v),"sha256":T.sha(v)} for k,v in wires.items()}
            body=lookup("mp0")[T.rs.MAP_FILES[0]]
            roles["MP0"]={"bytes":len(body),"sha256":T.sha(body)}
            roles["FEA"]={"bytes":len(fea["SCENE.NON_DRIVABLE.fealab"]),"sha256":scene["wire_sha256"]}
            proof={"roles":roles,"scene":scene,"road_revision_sha256":road["revision_sha256"],
                   "edition_sha256":road["edition_sha256"],"full_ordinary_mp0_container":True,
                   "native_map_accepted":False,"role_status":{k:("built_and_independently_opened_held"
                        if k in roles else "held_unresolved_not_created") for k in T.FORMAL}}
        result[lay]={**proof,"region_unrepresented_roads":blocks(road),
                     "cartographic_roles_read_back":sum(x in proof["roles"] for x in T.FORMAL),
                     "companion_typ_read_back":"TYP" in proof["roles"],
                     "parcel_count":len(road["pages"]),
                     "physical_s5":len(road["owners"]),"exact_s8":len(road["addresses"])}
        origins[lay]=lineage
    ga,na,fa,_=pairs["a"]; gb,nb,fb,_=pairs["b"]
    T.require(ga["source_declarations"]==gb["source_declarations"] and ga["source_coverage"]==gb["source_coverage"]
              and ga["edition_sha256"]!=gb["edition_sha256"] and semantic(ga)==semantic(gb)
              and na["street_names"]==nb["street_names"],"different physical editions must share logical region")
    rows=tuple(zip(origins["a"]["features"],origins["b"]["features"],strict=True))
    moved=sum(x["physical_s5_keys"]!=y["physical_s5_keys"] for x,y in rows)
    T.require(moved>0 and all(x["wire"]==y["wire"] for x,y in rows)
              and result["a"]["scene"]["wire_sha256"]==result["b"]["scene"]["wire_sha256"] and
              [v["sha256"] for v in result["a"]["scene"]["frames"]]==
              [v["sha256"] for v in result["b"]["scene"]["frames"]], "different diagnostic physical render")
    if region["recipe"]=="historical-018":
        mixed=lambda:T.ds.verify_resources(gb,all_members["names-a"],all_members["corners-a"],
                                            all_members["pdx-a"], all_members["search-a"])
    else:
        mixed=lambda:resources_module().read_pack(gb,*pack_wires(all_members["pack-a"],T)[:2])
    check_mixed(mixed,T.require)
    check_mixed(lambda:graphics.verify(gb,nb,fa),T.require)
    route=all_members["route"][render.ROUTE_PLAN]
    overlay=render.read_overlay(pairs,route,all_members["overlay"],start=region["start"],target=region["target"])
    raw,matrix=acceptance(a,T)
    master={"schema":"omega019-map-factory-v1-lab","version":VERSION,"status":T.SCOPE,
         "profile":region,"profiles":result,"source_commit":HEADS[0],"roles":list(T.FORMAL),
         "mixed_editions_refused":True,"remapped_fea_rows":moved,"route_host_validated_only":overlay,
         "matrix":matrix,"native_gates_promoted":[],"live_oem":False,"release":False,"iso_created":False}
    return {FINAL:T.encode(master),VERIFY:raw,"REGION.json":region_raw}


def recipes(ctx,rg):
    import route_render_019 as draw
    import lab_build_018 as L
    a,b,c,T,graphics=ctx
    old,captured=T.recipes(b,c,graphics,False)
    old={r.name:r for r in old}
    own={}
    def source(*paths):
        values={}
        for rel in ("integration/map_factory_019.py","integration/store_019.py",*paths):
            p=HERE.parent/rel
            captured[p]=own.setdefault(p,T.read(p,1_000_000))
            values["019/"+rel]=captured[p]
        return values
    route_new=("navigation/route_render_019.py","navigation/route_validation_019.py")
    mp0_shared=source()
    values={}
    for lay in T.LAYOUTS:
        ge,mp,no,co,pd,se,fe,cl=(T.keyname(k,lay) for k in
            ("geometry","mp0","names","corners","pdx","search","fea","closure"))
        add=lambda r:values.update({r.name:r})
        def road(v,lay=lay):
            from source_domains_018 import input_of
            return T.rs.geometry(c,split_road(input_of(v,"roads"),a),lay.upper())
        if rg["recipe"]=="historical-018":
            for k in (ge,mp,no,co,pd,se,fe,cl):
                add(old[k])
        else:
            from source_domains_018 import input_of
            r18=a/TREE/"omega_absolute_018/road/osm_bridge_018.py"
            captured[r18]=T.read(r18)
            rg_source=source("road/profile_019.py")
            add(replace(old[ge],source={**old[ge].source,**rg_source,"018/road/osm_bridge_018.py":captured[r18]},compile=road))
            add(old[mp])
            def pack(v,mp=mp):
                rd=T.rs.open_road(b,v[mp])
                current=profile(v["region"]["INPUT.json"],T)
                spec=attested_regional_spec(current,rd,input_of(v,"admin"),input_of(v,"poi"),T)
                wires,receipt=resources_module().compile_pack(c,rd,spec)
                return {**{pack_filename(k):val for k,val in wires.items()},
                        REGPACK:T.encode({"spec":spec,"members":sorted(wires),"receipt":receipt})}
            px=T.keyname("pack",lay)
            pack_source=source("resources/region_pack_019.py")
            evidence=HERE.parent/"resources/address_evidence_019.py"
            if evidence.is_file(): pack_source.update(source("resources/address_evidence_019.py"))
            add(L.Recipe(px,(mp,"admin","poi","region"),{**old[pd].source,**pack_source},pack))
            def fea(v,mp=mp,px=px):
                rd=T.rs.open_road(b,v[mp])
                spec,wires,_=pack_wires(v[px],T)
                names=resources_module().names_view(rd,spec,wires)
                return graphics.render(c,rd,names,input_of(v,"graphics"))
            add(L.Recipe(fe,(mp,px,"graphics"),{**old[fe].source,**pack_source},fea))
    add(replace(old["route"],source={**old["route"].source,**mp0_shared}))
    deps=tuple(k for k in values if not k.startswith("geometry-") and k!="route")
    def overlay(v):
        current=profile(v["region"]["INPUT.json"],T)
        pairs=overlay_inputs(ctx,v,current,verify_pack=False)
        return draw.diagnostic_overlay({k:p[:3] for k,p in pairs.items()},v["route"][draw.ROUTE_PLAN],
                                       start=current["start"],target=current["target"])
    ds=source(*route_new)
    overlay_parts=("mp0","names","fea") if rg["recipe"]=="historical-018" else ("mp0","pack","fea")
    overlay_base=tuple(T.keyname(p,q) for q in T.LAYOUTS for p in overlay_parts)
    add(L.Recipe("overlay",(*overlay_base,"route","region"),{**old["overlay"].source,**ds},overlay))
    add(L.Recipe("factory",(*deps,"route","overlay","region"),{**old["factory"].source,**ds},
                 lambda v:assemble(ctx,v,profile(v["region"]["INPUT.json"],T),v["region"]["INPUT.json"])))
    return list(values.values()),captured


def reopen(ctx,stage_dir,report):
    from lab_build_018 import read_outputs
    T=ctx[3]
    groups={n:read_outputs(stage_dir/n,item["files"]) for n,item in report["stages"].items()
            if not n.startswith("geometry-")}
    raw=groups["factory"]["REGION.json"]
    T.require(report["inputs"]["region"]==T.sha(raw),"profile does not match generation input")
    expected=assemble(ctx,groups,profile(raw,T),raw)
    T.require(groups["factory"]==expected,"new assembly differs from actual stored members")
    return T.parse(expected[FINAL])


def compare(ctx,first,second,left,right,strict):
    T=ctx[3]
    with ExitStack() as stack:
        if first.root.samefile(second.root):
            x=stack.enter_context(first.view(left))
            key=right if right is not None else first.state()[0]
            y=(key,*first.checked(key))
            if strict: raise ValueError("independent clean twins require separate stores")
        elif first.root.as_posix()<second.root.as_posix():
            x=stack.enter_context(first.view(left)); y=stack.enter_context(second.view(right))
        else:
            y=stack.enter_context(second.view(right)); x=stack.enter_context(first.view(left))
        lhs=reopen(ctx,x[1]/"stages",x[2]); rhs=reopen(ctx,y[1]/"stages",y[2])
        a,b=(v[2]["stages"] for v in (x,y))
        overlapping=set(a)&set(b)
        changed=sorted(k for k in overlapping if a[k]!=b[k])
        identical=x[0]==y[0] and x[2]==y[2] and lhs==rhs
        T.require(not strict or identical,"clean twin generation differs")
        bytes_equal=0
        if identical:
            members=[Path("MANIFEST.json")]+[Path("stages")/k/f for k,s in sorted(a.items()) for f in sorted(s["files"])]
            for name in members:
                raw=T.read(x[1]/name)
                T.require(raw==T.read(y[1]/name),"clean twins have different actual bytes")
                bytes_equal+=len(raw)
        return {"status":T.SCOPE,"identical":identical,"identical_bytes":bytes_equal,
                "from":x[0],"to":y[0],
                "from_profile":lhs["profile"]["id"],"to_profile":rhs["profile"]["id"],
                "different_stages":changed,"added_stages":sorted(set(b)-set(a)),"removed_stages":sorted(set(a)-set(b)),
                "identical_stage_count":len(overlapping)-len(changed),
                "before_files":1+sum(len(v["files"]) for v in a.values()),
                "after_files":1+sum(len(v["files"]) for v in b.values())}


def cli(argv=None):
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=VERSION)
    for k in ("base18","base17","base16"):
        parser.add_argument("--"+k,type=Path,required=True)
    tasks=parser.add_subparsers(dest="task",required=True)
    a=tasks.add_parser("seed"); a.add_argument("--inputs",type=Path,required=True)
    a.add_argument("--template",choices=("classic","bridges","terrace","switchback"),required=True)
    a.add_argument("--parcels",type=int)
    for key in ("plan","build","verify","compare","recover","prune","diagnose","release-guard"):
        a=tasks.add_parser(key)
        if key in ("plan","build"):
            a.add_argument("--inputs",type=Path,required=True)
        if key in ("build","verify","compare","recover","prune"):
            a.add_argument("--store",type=Path,required=True)
        if key in ("verify","compare","prune"):
            a.add_argument("--generation",required=key=="prune")
        if key=="build":
            a.add_argument("--reserve-bytes",type=int,default=1<<20)
        if key=="compare":
            a.add_argument("--other",type=Path,required=True)
            a.add_argument("--other-generation")
            a.add_argument("--strict-twins",action="store_true")
        if key in ("recover","prune"):
            a.add_argument("--apply",action="store_true")
    args=parser.parse_args(argv)
    try:
        ctx=boot(args.base18,args.base17,args.base16)
        a,b,c,T,_=ctx
        import lab_build_018 as L
        from store_019 import Store019
        if args.task=="seed":
            data=init_inputs(ctx,args.inputs,args.template,args.parcels)
        elif args.task in ("plan","build"):
            inputs,rg=read_bundle(args.inputs,T)
            ways,captured=recipes(ctx,rg)
            if args.task=="plan":
                ordered,_=L.plan(ways,inputs,["factory"])
                data={"version":VERSION,"profile":rg,"status":T.SCOPE,
                      "stages":{v.name:sorted(v.deps) for v in ordered}}
            else:
                def verify(stage_dir,record):
                    T.require(all(T.read(p,1_000_000)==v for p,v in captured.items()),
                              "recipe source changed during held transaction")
                    reopen(ctx,stage_dir,record)
                s=Store019(args.store,create=True)
                data,_=s.build(ways,inputs,["factory"],verify=verify,reserve=args.reserve_bytes)
        elif args.task=="verify":
            with Store019(args.store).view(args.generation) as (key,root,record):
                data={"generation":key,"result":reopen(ctx,root/"stages",record)}
        elif args.task=="compare":
            data=compare(ctx,Store019(args.store),Store019(args.other),args.generation,args.other_generation,
                         args.strict_twins)
        elif args.task=="recover":
            data=Store019(args.store).recover_staging(apply=args.apply)
        elif args.task=="prune":
            data=Store019(args.store).prune(args.generation,apply=args.apply)
        else:
            data={"version":VERSION,"status":T.SCOPE,"runtime_blockers":T.FRONTIER,
                  "new_native_gates":[],"installable_media_permitted":False}
        sys.stdout.buffer.write(T.encode(data))
        return 3 if args.task=="release-guard" else 0
    except (OSError,ValueError,TypeError,KeyError,IndexError,ImportError,AttributeError,struct.error,zlib.error,
            subprocess.SubprocessError) as exc:
        print("refused: "+str(exc),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(cli())
