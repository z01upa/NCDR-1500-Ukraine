#!/usr/bin/env python3
"""Replay six OMEGA016 components and durable typed handoffs, permanently NON_DRIVABLE."""
from argparse import ArgumentParser
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from hashlib import file_digest,sha256
from importlib.util import module_from_spec,spec_from_file_location
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent
CAMPAIGN=HERE.parent
TREE=Path("research/omega-native-open-blocker-001")
BASE="1d0c3bd4f7d58ca0e9b35afd0eaf8d378a296880"
REVS={"008":"bb77e78e59eed93179345b1d4cd2a11f5c69a387",
      "009":"8768613593da0e81b8aa71d5d656eb06712d28c3",
      "011":"f3811485a3f76977114d70ed045037f89980812b",
      "014":"7ca5eeff19c899cbe3550819282d80dbee7473d6"}
MATRIX=Path("omega_absolute_008/release-engineering/ACCEPTANCE-008.json")
MATRIX_SHA="02445f3766d6b49f6b1e1408c6c8fecb08bb7935cb3bf027fbc2dc07084dc965"
BASE_MANIFEST="fea005ff2a40fd0313db2f5a38df633b78fbf8008e06d7f88e82e5068c7ca147"
GRAPH="d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
ISO="0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
MP0="5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a"
FEA="dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b"
COARSE="1ab82d18d586d1b2a2cf87ff992d140a4d7b6d6050371fbdde816a3da8504106"
CORNER="e383f2632da3bf69786953556f298ff09d8fb134a053806a494efd6eb0cb23a6"
PUB_OUT="FULL-CHAIN-016.json"
WORK="private.NON_DRIVABLE"
NO_GO="BLOCKER 001 / NO_GO"
SCHEMA="omega016-held-interoperability-and-typed-handoffs-v1"
MATRIX_PROOF=dict(groups=31,historical=17,scoped_inherited=["B01","D05"],new_full=0,matrix_sha256=MATRIX_SHA)
FLAGS={k:False for k in ("installable","media_created","live_ce","live_w32a","native_route",
                         "live_data_manager","live_atlas","physical_observation")}
LOCK=HERE/"LANE-PINS-016.json"
ENTRY={"platform":"platform/linux_r2d_threads_016.py",
       "provider":"provider/provider_contract_016.py",
       "navigation":"navigation/native_goal_order_016.py",
       "road":"road/author_road_016.py",
       "resources":"resources/author_pdx_016.py",
       "atlas":"atlas/atlas_display_016.py"}
FROZEN={
 "omega_absolute_015/integration/map_factory_015.py":"a95f5b73e93c16e2544397d93351b66bb96c9f5f4daea632553a2c81e50ecde0",
 "omega_absolute_015/integration/source_handoff_015.py":"38d83562c716b6b0ab809cdaa96fdbe21aea43a71ca786bc8eceaa11b6bb6d52",
 "omega_absolute_015/integration/author_handoff_015.py":"6d333e2aa13acc0a1b457439737cf209a66a841e9dfa31f9b11656ebc954546c",
 "omega_absolute_015/resources/corners_resource_015.py":"75a78f446c172d0b2100fab5c3f95381e3978b638ebaa97ac7103a3b93311277",
 "omega_absolute_012/atlas/coarse_fea_012.py":"631833f8fbaf2500791588645cc2b09506765cb4d426dca1160c567da84ceb17"}
NODES={
 "h26":((),("repo_008","repo_009","repo_014","h26_zip","mf002_zip")),
 "coarse":(("h26",),("repo_011","h26_zip","mf002_zip","decoded","modules","benelux")),
 "atlas":(("coarse",),("repo_014","repo_011","decoded","modules","benelux")),
 "platform":((),("toolchain_root","comparison_root","sh4cc_root","kernel")),
 "provider":((),()),
 "navigation":((),("modules","benelux")),
 "road":((),("modules",)),
 "resources":((),("modules","benelux")),
 "corners":((),("repo_014","modules","benelux")),
 "original-binding":(("atlas","navigation","resources"),("benelux",)),
 "road-comparator":(("road",),()),
 "author-binding":(("atlas","resources","road","corners","h26"),("repo",)),
 "runtime-boundary":(("platform","provider"),()),
}
PROFILES={"campaign":("original-binding","author-binding","runtime-boundary","road-comparator"),
          "compile":("author-binding","road-comparator"),"compat":("runtime-boundary",)}


def need(ok,msg):
    if not ok: raise ValueError(msg)


def sha(b): return sha256(b).hexdigest()


def packed(obj):
    return (json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")


def strict(raw):
    def pairs(t):
        r=dict(t)
        need(len(r)==len(t),"duplicate JSON key")
        return r
    return json.loads(raw,object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON number")))


def safe(name):
    return (type(name) is str and not name.startswith("/") and
            all(re.fullmatch(r"[A-Za-z0-9._-]+",n) and n not in (".","..") for n in name.split("/")))


def file_rec(p):
    need(not p.is_symlink() and p.is_file(),"reviewed ordinary file required: "+p.name)
    stat=p.stat()
    with p.open("rb") as f:
        h=file_digest(f,"sha256").hexdigest()
    last=p.stat()
    same=lambda q:(q.st_dev,q.st_ino,q.st_size,q.st_mtime_ns,q.st_ctime_ns)
    need(same(last)==same(stat),"input bytes changed while hashing: "+p.name)
    return dict(bytes=stat.st_size,sha256=h)


def pinned(p,h):
    r=file_rec(p)
    need(r["sha256"]==h,"exact prior/lane bytes required: "+p.name)
    return p.read_bytes()


def revision(p):
    return subprocess.check_output(("git","--no-replace-objects","-C",str(p),"rev-parse","HEAD"),text=True).strip()


def inventory(p):
    need(p.is_dir() and not p.is_symlink(),"missing private directory")
    d={}
    for child in sorted(p.rglob("*")):
        name=child.relative_to(p).as_posix()
        need(safe(name) and not child.is_symlink(),"unsafe stage member")
        if child.is_dir(): continue
        need(not name.upper().endswith((".ISO",".BIN",".EXE",".FNT")),"staging cannot contain executable, ISO or original blob")
        d[name]=file_rec(child)
    return d


def plan(profile):
    seen=set()
    def visit(n):
        if n in seen: return
        seen.add(n)
        for other in NODES[n][0]: visit(other)
    for n in PROFILES[profile]: visit(n)
    return {n:{"after":list(NODES[n][0]),"inputs":list(NODES[n][1])} for n in sorted(seen)}


def load_exact(path,digest,name):
    raw=pinned(path,digest)
    spec=spec_from_file_location(name,path)
    m=module_from_spec(spec)
    sys.modules[name]=m
    exec(compile(raw,str(path),"exec"),vars(m))
    return m


def require_blocked(r):
    need(type(r) is dict,"stage stdout must be a JSON object")
    for k in ("gates_promoted","accepted_gates","new_gates_promoted","new_acceptance_criteria"):
        need(k not in r or r[k]==[],"new component cannot emit a promoted gate")
    for k in FLAGS.keys() | {"native_SetDestination_or_RouteCalculation","route_finalization_complete",
          "live_ce_run","live_PDX_open","live_CTY_open","actual_CID_frame","iso_created","live_graphics_provider"}:
        need(k not in r or r[k] is False,"stage exceeded scoped private compatibility: "+k)


def check_matching_titles(pdx,corner,left,right,pdx_reader,corner_reader):
    """Read concrete PDX→physical S5→S7 RD→directed IOF/IL. No system binding."""
    ppages={p:left[f"PARCEL-{p}.NON_DRIVABLE.page"] for p in (31,47)}
    cpages={p:right[f"PARCEL-{p}.NON_DRIVABLE.page"] for p in (31,47)}
    graph=sha(packed([[p,sha(b)] for p,b in ppages.items()]))
    need(graph==pdx["graph_sha256"]==corner["fictional_graph_sha256"]==CORNER and
         ppages==cpages,"independent components cannot use different physical page bytes")
    var, label=pdx["common_disabled_sha256"],corner["common_not_oem_sha256"]
    need(var!=label,"separate disabled resource scopes required")
    corner_proof=corner_reader.corner_members(right,corner)
    cty=left["CTY.NON_DRIVABLE.logical"]
    need(sha(cty[:84])==var,"exact physically bound city identity missing")
    decoded=pdx_reader.read(left["PDX.NON_DRIVABLE.zip1"],cty,cty[:84],ppages)
    need(decoded["rows"]==(73,8),"expected complete fictional PDX catalogues")
    joins=[]
    for kind,cat in sorted(decoded["categories"].items()):
        for stage,buckets in zip(("primary","secondary"),cat[4:],strict=True):
            for _, rows in buckets:
                for item in rows:
                    k=item[8]
                    rd=decoded["edges"][k][0]
                    directed=corner_proof["explicit_owner_lists"].get(str(rd),[])
                    joins.append([kind,stage,sha(item[-1]),k,rd,[[t,h] for t,h,_ in directed]])
    need(len(joins)==81 and all(j[-1] for j in joins),"compiled PDX row lacks exact RD/IOF owner")
    by_rd=sorted({j[4] for j in joins})
    return dict(physical_graph_sha256=graph,byte_identical_pages={str(p):file_rec_implicit(b) for p,b in ppages.items()},
                joined_records=len(joins),s7_rd_owners=by_rd,directed_IL_rows=corner_proof["rows"],
                joined_lookup_sha256=sha(packed(joins)),pdx_cty_label_scope=var,
                rd_typ_iof_il_label_scope=label,native_combined_resource_open=False,
                can_merge_native_edition=False)


def file_rec_implicit(b): return dict(bytes=len(b),sha256=sha(b))


def members(stage,recipe,receipt):
    files=receipt["files"]
    directory=stage/recipe
    need(set(p.name for p in directory.iterdir())==set(files)|{"RECEIPT.json"} and
         inventory(directory)["RECEIPT.json"]["sha256"]==sha((stage/"stdout.json").read_bytes()),
         "actual author members or receipt missing")
    return {n:pinned(directory/n,d["sha256"]) for n,d in files.items()}


class Replay:
    def __init__(self,a):
        self.a=a
        self.graph=plan(a.profile)
        self.req={n for v in self.graph.values() for n in v["inputs"]}|{"repo"}
        need(all(getattr(a,n) is not None for n in self.req),"missing inputs: "+", ".join(n for n in sorted(self.req) if getattr(a,n) is None))
        self.paths={n:getattr(a,n).absolute() for n in self.req}
        self.old=self.paths["repo"]/TREE
        self.playbook=strict(LOCK.read_bytes())
        need(self.playbook.get("schema")=="omega016-pins-v1" and self.playbook.get("base_commit")==BASE,"wrong reviewed lane lock")
        self.m=self.baseline()
        self.source={k:file_rec(self.paths[k]) for k in self.req&{"h26_zip","mf002_zip","benelux","kernel"}}
        for k,h in (("benelux",ISO),("h26_zip","a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"),
                    ("mf002_zip","65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"),
                    ("kernel","29d9b2aba604a0f53a5dc3b5d0f2b8e35d497de1129f8ee5139eb6fdf0db692f")):
            if k in self.source: need(self.source[k]["sha256"]==h,"wrong pinned input: "+k)
        self.all_code=self.check_locks()

    def baseline(self):
        need(revision(self.paths["repo"])==BASE,"wrong exact previous 015 checkout")
        for k,want in REVS.items():
            if "repo_"+k in self.paths: need(revision(self.paths["repo_"+k])==want,"wrong historical checkout "+k)
        prev=self.old/"omega_absolute_015"
        rows=strict(pinned(prev/"SHA256-MANIFEST.json",BASE_MANIFEST))["files"]
        need(type(rows) is dict and len(rows)==75,"incomplete OMEGA 015 parent manifest")
        need(all(safe(n) and file_rec(prev/n)==v for n,v in rows.items()),"immutable OMEGA 015 member drift")
        for rel,h in FROZEN.items(): pinned(self.old/rel,h)
        buf=pinned(self.old/MATRIX,MATRIX_SHA)
        m=strict(buf)
        need(len(m["gates"])==31 and len(m["historical_crosswalk"])==17 and
             m["passed_scoped"]==["B01","D05"] and m["full_release_gates_confirmed"]==0,
             "unchanged 31/17 acceptance required")
        return buf

    def check_locks(self):
        all_code={}
        expected=set(self.graph.keys()&ENTRY.keys())
        if "road-comparator" in self.graph: expected.add("navigation")
        for lane in sorted(expected):
            ref=self.playbook["lanes"][lane]
            need(set(ref)=={"code","stdout_sha256"} and ENTRY[lane] in ref["code"] and
                 re.fullmatch("[0-9a-f]{64}",ref["stdout_sha256"]),"missing exact lane lock: "+lane)
            for name,h in ref["code"].items():
                need(safe(name) and name.startswith(lane+"/") and name not in all_code,"unexpected lane input: "+name)
                all_code[name]=file_rec(CAMPAIGN/name)
                need(all_code[name]["sha256"]==h,"lane source drift: "+name)
        return all_code

    def exec(self, tool, args, w, exact=None, bounded=False):
        cp=subprocess.run([sys.executable,"-B",str(tool),*map(str,args)],cwd=w,timeout=900,
                          capture_output=True,env={**os.environ,"LC_ALL":"C","TZ":"UTC","PYTHONDONTWRITEBYTECODE":"1"})
        need(cp.returncode==0,"child refused: "+tool.name+" rc="+str(cp.returncode)+": "+cp.stderr.decode(errors="replace")[-500:].strip())
        need(0<len(cp.stdout)<6*1024**2 and (exact is None or sha(cp.stdout)==exact),
             "unexpected child receipt: "+tool.name+" "+sha(cp.stdout))
        obj=strict(cp.stdout)
        if bounded: require_blocked(obj)
        (w/"stdout.json").write_bytes(cp.stdout)
        return obj

    def receipt(self,k,work):
        return strict((work/k/"stdout.json").read_bytes())

    def lane(self,k,w,args):
        q=self.playbook["lanes"][k]
        return self.exec(CAMPAIGN/ENTRY[k],args,w,q["stdout_sha256"],True)

    def stage(self,k,work):
        P=self.paths
        w=work/k
        w.mkdir(mode=0o700)
        locked_args=("--repo",P["repo"])
        if k=="h26":
            r=self.exec(self.old/"omega_absolute_015/integration/map_factory_015.py",
                        ("run","--profile","held","--jobs",1,"--output",w/"strict.NON_DRIVABLE",
                         *sum((("--"+n.replace("_","-"),P[n]) for n in NODES[k][1]),())),w)
            pair=w/"strict.NON_DRIVABLE/private.NON_DRIVABLE/h26/pair.NON_DRIVABLE"
            need(file_rec(pair/"GEO-BASIS.NON_DRIVABLE.mp0lab")["sha256"]==GRAPH and not r["installable"],
                 "exact strict H26 pair not reproduced")
            summary={"strict_graph_sha256":GRAPH,"held_roles":8,"same_body_wrong_revision_refused":True}
        elif k=="coarse":
            pair=work/"h26/strict.NON_DRIVABLE/private.NON_DRIVABLE/h26/pair.NON_DRIVABLE"
            r=self.exec(self.old/"omega_absolute_012/atlas/coarse_fea_012.py",
                   ("--repo",P["repo_011"],"--held",pair,"--h26-zip",P["h26_zip"],"--mf002-zip",P["mf002_zip"],
                   "--decoded",P["decoded"],"--modules",P["modules"],"--original",P["benelux"],
                   "--output",w/"layer.NON_DRIVABLE"),w,"194c37c12b07846043e9b891a01e64aba12ed5ced1b0a9214e8a1fc7d2df83d0",True)
            summary={"coarse_source_sha256":COARSE,"strict_graph_sha256":GRAPH,"reuse_not_a_new_acceptance":True}
        elif k=="atlas":
            r=self.lane(k,w,(*locked_args,"--repo-014",P["repo_014"],"--repo-011",P["repo_011"],
                   "--decoded",P["decoded"],"--modules",P["modules"],"--original",P["benelux"],
                   "--coarse",work/"coarse/layer.NON_DRIVABLE","--output",w/"frames.NON_DRIVABLE"))
            q=r["author_h26"]
            need(r["original_iso_sha256"]==ISO and r["original_fea_sha256"]==FEA and
                 q["graph_mp0_sha256"]==GRAPH and q["coarse_fea_sha256"]==COARSE and
                 inventory(w/"frames.NON_DRIVABLE")==r["private_output"] and r["native_glyph_pixels"]==0,
                 "new display actually used different source, scope or staged bytes")
            summary={"graph_mp0_sha256":GRAPH,"actual_diagnostic_frames":len(r["original_panels"])+sum(v["text_processed"] for v in q["views"]),
                     "authored_fea_sha256":q["labeled_fea_sha256"],"no_live_atlas":True}
        elif k=="platform":
            r=self.lane(k,w,(*locked_args,*sum((("--"+n.replace("_","-"),P[n]) for n in NODES[k][1]),())))
            summary={"evidence_class":"documented_open_Linux_SuperH_R2D_only","no_live_ce":True}
        elif k=="provider":
            with TemporaryDirectory(dir=w,prefix="provider-private-") as tmp:
                r=self.lane(k,w,("run","--scratch",Path(tmp)))
            summary={"evidence_class":"documented_host_file_contract_only","no_live_w32a":True}
        elif k=="navigation":
            r=self.lane(k,w,(*locked_args,"--modules",P["modules"],"--original",P["benelux"]))
            need(r["original_BeNeLux_iso_sha256"]==ISO and r["original_MP0_sha256"]==MP0,
                 "route evidence is not from exact original")
            summary={"exact_original_mp0_sha256":MP0,"provider_context_synthesized":False,"native_route_complete":False}
        elif k=="road":
            r=self.lane(k,w,(*locked_args,"--modules",P["modules"],"--output",w/"road.NON_DRIVABLE"))
            need(len(r["layout_reports"])==2,"new independent authored road layouts missing")
            summary={"road_graph_source_sha256":r["source_sha256"],
                     "physical_revision_sha256":{layout:x["revision_sha256"] for layout,x in r["layout_reports"].items()},
                     "routable_author_H26":False}
        elif k=="resources":
            r=self.lane(k,w,(*locked_args,"--modules",P["modules"],"--original",P["benelux"],
                             "--output",w/"author.NON_DRIVABLE.pdx"))
            need(r["graph_sha256"]==CORNER and r["primary_secondary_rows"]==[73,8],"expected exact fictional PDX graph")
            summary={"role":"PDX+CTY independent logical+physical","graph_sha256":CORNER,"native_open":False}
        elif k=="corners":
            r=self.exec(self.old/"omega_absolute_015/resources/corners_resource_015.py",
                       ("--repo",P["repo_014"],"--modules",P["modules"],"--original",P["benelux"],
                        "--out",w/"original-fixture.NON_DRIVABLE.corners"),w,
                        "57f98c0adf9c025354dd939f3d241e037b29b749e09ae735d5053aa105055b71",True)
            summary={"graph_sha256":r["fictional_graph_sha256"],"reuse_not_a_new_acceptance":True}
        elif k=="original-binding":
            rel="omega_absolute_015/integration/source_handoff_015.py"
            source=load_exact(self.old/rel,FROZEN[rel],"_source_handoff_016")
            n=self.receipt("navigation",work)
            atlas=self.receipt("atlas",work)
            px=self.receipt("resources",work)["original_readonly"]
            need(px["mp0_sha256"]==n["original_MP0_sha256"]==MP0 and not px["header_and_row_data_copied"],
                 "original PDX control cannot be substituted for authored resource")
            summary=source.bind(P["benelux"],{"original":{"iso_sha256":n["original_BeNeLux_iso_sha256"],"mp0_sha256":n["original_MP0_sha256"]}},
                            {**atlas,"source_fea_sha256":atlas["original_fea_sha256"]},px["source_iso_sha256"])
            (w/"original-binding.json").write_bytes(packed(summary))
        elif k=="road-comparator":
            entry="navigation/fictional_route_control_016.py"
            need(entry in self.all_code and "road/ROAD-FIXTURE-016.json" in self.all_code,
                 "unlocked fictional graph comparator")
            r=self.exec(CAMPAIGN/entry,("--transaction",work/"road/road.NON_DRIVABLE"),w,
                        self.playbook["additional"]["road-comparator"],True)
            need(r["native_provider"] is False and r["logical_path_invariant_with_changed_physical_keys"] is True,
                 "independent comparator altered expected scope")
            summary={"logic_unchanged_under_two_physical_layouts":True,"native_route_proven":False}
        elif k=="author-binding":
            d=self.receipt("resources",work)
            c=self.receipt("corners",work)
            road=self.receipt("road",work)
            atlas=self.receipt("atlas",work)
            n=self.receipt("h26",work)
            a=members(work/"resources","author.NON_DRIVABLE.pdx",d)
            b=members(work/"corners","original-fixture.NON_DRIVABLE.corners",c)
            pdx=load_exact(CAMPAIGN/"resources/pdx_read_016.py",self.all_code["resources/pdx_read_016.py"]["sha256"],"_pdx_independent")
            rel="omega_absolute_015/integration/author_handoff_015.py"
            corners=load_exact(self.old/rel,FROZEN[rel],"_corners_independent")
            authored=check_matching_titles(d,c,a,b,pdx,corners)
            nested=h26_graph_from_receipt(n)
            need(nested==atlas["author_h26"]["graph_mp0_sha256"]==GRAPH and
                 len({road["source_sha256"],authored["physical_graph_sha256"],GRAPH,MP0})==4 and
                 all(r["revision_sha256"] not in (GRAPH,CORNER,MP0) for r in road["layout_reports"].values()),
                 "edition domain mixed or unpinned")
            mixed={}
            for layout in sorted(road["layout_reports"]):
                dest=w/("mixed-"+layout)
                dest.mkdir(mode=0o700)
                entry="resources/address_handoff_016.py"
                need(entry in self.all_code,"unlocked typed address handoff")
                q=self.exec(CAMPAIGN/entry,("--repo",P["repo"],"--pdx-output",work/"resources/author.NON_DRIVABLE.pdx",
                                  "--road-layout",work/"road/road.NON_DRIVABLE"/layout),dest,
                                  self.playbook["additional"]["address-"+layout],True)
                need(q["same_stock_edition_proven"] is False and q["same_live_provider_proven"] is False
                     and q["pdx_graph_sha256"]==CORNER and q["pdx_and_015_corners_share_exact_graph_pages"] is True,
                     "component mistaken for mixed native edition")
                mixed[layout]={"sha256":file_rec(dest/"stdout.json")["sha256"],"foreign_layout_joined":False}
            summary={"fictional_pdx_to_corners":authored,"foreign_road_stage_controls":mixed,
                     "strict_H26_display_bound_to_its_graph":True,
                     "nonmergeable_domains":{"author_visual":GRAPH,"fictional_address":CORNER,
                     "fictional_road":road["source_sha256"],"previous_original":MP0},
                     "raw_repacking_between_domains_forbidden":True,"gates_promoted":[]}
            (w/"author-binding.json").write_bytes(packed(summary))
        else:
            s=self.receipt("platform",work)
            a=self.receipt("provider",work)
            need(s["schema"]=="omega016-linux-r2d-thread-scheduler-v1" and s["live_ce_run"] is False and
                 s["linux_user_mode_preemption"] is True and s["linux_futex_sleep_wake"] is True and
                 a["schema"]=="OMEGA016.provider-file-contract.v1" and a["acceptance"]["native_credit"] is False and
                 a["scope"]=="linux_posix_control_only" and
                 all(a["handoff"][n]["live_provider_admitted"] is False for n in ("route","atlas")),
                 "independent reference evidence cannot substitute OEM services")
            summary=dict(separate_native_evidence_required=True,no_created_context_tunnel=True,
                         live_W32A_proven=False,live_Filesys_proven=False,
                         first_open_dependency="official OEM runtime unavailable",
                         route_context="no genuine shared provider-session witness")
            (w/"runtime-boundary.json").write_bytes(packed(summary))
        members_now=inventory(w)
        return {"after":self.graph[k]["after"],"scope":summary,"inventory":members_now}

    def execute(self,out):
        out.mkdir(mode=0o700)
        work=out/WORK
        work.mkdir(mode=0o700)
        done,pending={},{}
        with ThreadPoolExecutor(max_workers=self.a.jobs) as pool:
            while done.keys()!=self.graph.keys():
                ready=[n for n,stage in self.graph.items() if n not in done and n not in pending.values()
                    and set(stage["after"])<=done.keys()]
                for n in ready[:self.a.jobs-len(pending)]:
                    pending[pool.submit(self.stage,n,work)]=n
                need(pending,"dependency cycle")
                finished,_=wait(pending,return_when=FIRST_COMPLETED)
                for f in sorted(finished,key=pending.__getitem__):
                    done[pending.pop(f)]=f.result()
        need(self.baseline()==self.m and self.all_code==self.check_locks() and
             self.source=={k:file_rec(self.paths[k]) for k in self.source},"input changed during build")
        (out/"ACCEPTANCE-008.json").write_bytes(self.m)
        (out/"DO-NOT-INSTALL.txt").write_text(NO_GO+"\nNo installation, navigation or physical media.\n",encoding="ascii")
        r={"schema":SCHEMA,"profile":self.a.profile,"base_commit":BASE,"release":NO_GO,
           "acceptance":MATRIX_PROOF,"gates_promoted":[],"stages":done,"inputs":self.source,
           "reviewed_lane_source":self.all_code,"roles":role_ledger(),**FLAGS}
        (out/PUB_OUT).write_bytes(packed(r))
        need(open_output(out)==r,"staged output readback differs")
        return r


def h26_graph_from_receipt(n):
    need(n["roles" if "roles" in n else "role_status"] is not None and "h26" in n["stages"],
         "inherited strict proof missing")
    return n["stages"]["h26"]["observed"]["strict_graph"]


def role_ledger():
    return {role:{
        "strict_h26":"held disabled only" if role in ("CL","CT","CTY","FEA","MP0","RD","RL","RT")
            else "partial" if role=="PDX" else "not a released resource",
        "new_observation":{"FEA":"detached 1:200000 visual test","PDX":"complete disabled fictional test",
            "CTY":"fictional pair with PDX","IOF":"inherited fictional graph seamed only offline",
            "IL":"inherited fictional directions, exact PDX/S7/RD association"}.get(role,None)}
        for role in ("CL","CT","CTY","FEA","IL","IOF","MP0","PDX","RD","RL","RT","ZONE.CFG")}


def open_output(out):
    need(out.is_dir() and not out.is_symlink() and out.name.endswith(".NON_DRIVABLE"),"not a private output")
    doc=strict((out/PUB_OUT).read_bytes())
    profile=doc["profile"]
    need(doc["schema"]==SCHEMA and doc["release"]==NO_GO and doc["base_commit"]==BASE
         and doc["acceptance"]==MATRIX_PROOF and doc["gates_promoted"]==[]
         and doc["roles"]==role_ledger() and all(doc[k] is v for k,v in FLAGS.items()),
         "scope or status changed")
    pinned(out/"ACCEPTANCE-008.json",MATRIX_SHA)
    work=out/WORK
    graph=plan(profile)
    need({f.name for f in out.iterdir()}=={PUB_OUT,WORK,"ACCEPTANCE-008.json","DO-NOT-INSTALL.txt"} and
         {f.name for f in work.iterdir()}==set(doc["stages"])==set(graph),"stage membership mismatch")
    for n,stage in doc["stages"].items():
        need(stage["after"]==graph[n]["after"] and stage["inventory"]==inventory(work/n),"staged bytes drift: "+n)
    return doc


def compare(a,b):
    need(a!=b and a.resolve()!=b.resolve(),"two different build roots required")
    need(open_output(a)==open_output(b),"build receipts differ")
    x,y=inventory(a),inventory(b)
    need(x==y,"different stage trees")
    for n in x:
        with (a/n).open("rb") as left, (b/n).open("rb") as right:
            for block in iter(lambda:left.read(1<<20),b""):
                need(block==right.read(len(block)),"actual staged bytes changed: "+n)
            need(right.read(1)==b"","extra staged bytes")
    return dict(schema=SCHEMA,release=NO_GO,identical_files=len(x),identical_bytes=sum(i["bytes"] for i in x.values()),
                receipt_sha256=x[PUB_OUT]["sha256"],stages=list(open_output(a)["stages"]),gates_promoted=[])


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("plan","run","verify","compare","inspect","release-guard"))
    p.add_argument("--profile",choices=PROFILES,default="campaign")
    p.add_argument("--jobs",choices=(1,2),type=int,default=1)
    for n in sorted({n for _,seq in NODES.values() for n in seq}|{"repo","output","other"}):
        p.add_argument("--"+n.replace("_","-"),type=Path)
    a=p.parse_args(argv)
    try:
        if a.action=="release-guard":
            sys.stdout.buffer.write(packed(dict(release=NO_GO,**FLAGS)))
            return 3
        if a.action=="plan": result={"schema":SCHEMA,"release":NO_GO,"stages":plan(a.profile),"profile":a.profile}
        else:
            need(a.output is not None,"need an output path")
            out=a.output.absolute()
            if a.action=="compare":
                need(a.other is not None,"need a second build")
                result=compare(out,a.other.absolute())
            elif a.action=="inspect":
                result={n:r["scope"] for n,r in open_output(out)["stages"].items()}
            else:
                need(out.parent.is_dir() and out.name.endswith(".NON_DRIVABLE") and
                     (a.action=="verify" or not os.path.lexists(out)),"private fresh output required")
                r=Replay(a)
                with TemporaryDirectory(dir=out.parent,prefix=".omega016-replay-") as d:
                    tmp=Path(d)/"new.NON_DRIVABLE"
                    result=r.execute(tmp)
                    if a.action=="run":
                        need(not os.path.lexists(out),"existing build must not be replaced")
                        tmp.rename(out)
                    else:
                        result={**compare(out,tmp),"fresh_rebuild":True}
        sys.stdout.buffer.write(packed(result))
        return 0
    except (OSError,RuntimeError,TypeError,ValueError,KeyError,subprocess.SubprocessError) as e:
        print("OMEGA 016 HOLD: "+str(e),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
