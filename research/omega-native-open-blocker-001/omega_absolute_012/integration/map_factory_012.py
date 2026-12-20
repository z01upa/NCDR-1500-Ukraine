#!/usr/bin/env python3
"""Fresh strict H26 laboratory convergence. All produced datasets are held, not installable."""
from argparse import ArgumentParser
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
from zipfile import ZipFile

TREE = Path("research/omega-native-open-blocker-001")
HERE = Path(__file__).resolve().parent
CAMPAIGN = HERE.parent
LOCK = HERE / "LANE-PINS-012.json"
OLD_TOOLS_PIN = "1f75d50bf9543a4f18ef1ef07449e23039d5442c771c8418c256996ce6fe07ff"
# Import narrow file/transaction helpers from an immutable earlier review; never
# execute the old campaign entrypoint or silently fall back to a different tree.
CODE = CAMPAIGN.parent/"omega_absolute_011/integration/map_factory_011.py"
raw = CODE.read_bytes()
if hashlib.sha256(raw).hexdigest() != OLD_TOOLS_PIN:
    raise SystemExit("OMEGA 012 HOLD: frozen 011 helper changed")
frozen = types.ModuleType("omega011_pinned_transaction_helpers")
frozen.__file__ = str(CODE)
exec(compile(raw, str(CODE), "exec"), frozen.__dict__)
from_args = ("Refused","need","sha","obj_bytes","strict_load","is_hash","plain","safe_key",
             "file_record","pinned","tree_inventory","git","publish","write_new")
globals().update({k:getattr(frozen,k) for k in from_args})

REVS = {**frozen.REVS, "011": "f3811485a3f76977114d70ed045037f89980812b"}
MANIFESTS = {**frozen.MANIFESTS,"011":"99716dcbc2a3e57ac93b7b12fd4f8fab6a88e2cdebbb65d2a8b0706cff7b5547"}
SCHEMA = "omega012-strict-held-convergence-v1"
LOCK_SCHEMA = "omega012-fixed-entrypoint-lock-v1"
NO_GO = frozen.NO_GO
REPORT = "FULL-CHAIN-012.json"
MATRIX = frozen.MATRIX
MATRIX_SHA = frozen.MATRIX_SHA
HELD_H26 = frozen.H26_CAPSULE
PAIR_PIN = frozen.PAIR_RECEIPT
GRAPH = frozen.MF005
FEA = frozen.FEA
PAIR_MP0 = frozen.PAIR_MP0
PAIR_FEA = frozen.PAIR_FEA
COARSE = "coarse.NON_DRIVABLE"
COARSE_FEA = "GRAPH-DISPLAY-200K.NON_DRIVABLE.fealab"
COARSE_PROOF = "H26-COARSE-FEA-012.json"
S8_OUT = "parcel.NON_DRIVABLE.s8"
ROAD_OUT = "identity.NON_DRIVABLE"
OLD_GRAPH = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
OLD_ENTRY = "H26-METRIC.NON_DRIVABLE/disabled/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"
CAPSULE_DIR = "h26.NON_DRIVABLE"
PAIR_DIR = "pair.NON_DRIVABLE"
H26 = frozen.H26_REPORT
ROLES = frozen.ROLES
BASE_HELD = frozen.HELD
INPUT_FILES = {k:v for k,v in frozen.INPUT_FILES.items() if k!="historic_turns"}
INPUT_FILES["scandinavia"] = (501352448,"58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c")

STAGES = {
    "h26": ((),("repo_008","repo_009","h26_zip","mf002_zip"),
            "exact strict H26; unchanged MP0 and baseline FEA remain held"),
    "revision-control": (("h26",),("repo_009","mf002_zip"),
                         "actual same-parcel-body older graph refused by exact H26 handoff"),
    "sh4": ((),("toolchain_root",),"standalone written SH-4 arithmetic, not a Windows CE session"),
    "road": (("h26",),("benelux","scandinavia","modules"),
             "original and strict H26 typed-incidence tables; no author permissions"),
    "resources": (("h26",),("benelux","scandinavia","modules"),
                  "scoped native layout component; no automatic completion of native author roles"),
    "navigation": ((),("benelux","modules"),
                   "original scoped stock components; no destination, native route, or live provider"),
    "atlas": (("h26",),("benelux","h26_zip","mf002_zip","decoded","modules"),
              "new separately held FEA candidate on the exact strict MP0, not native Atlas"),
    "display-handoff": (("h26","atlas"),(),
                        "materialized new held graphical pair; no address, navigation or release substitution"),
}
PROFILES = {
    "campaign": ("revision-control","sh4","road","resources","navigation","display-handoff"),
    "compiler": ("revision-control","road","resources","display-handoff"),
    "held": ("revision-control",),
    "architecture": ("sh4",),
    "road": ("road",),
    "resources": ("resources",),
    "navigation": ("navigation",),
    "visual": ("display-handoff",),
}
# Command topology is source-defined. Lock data can pin bytes, never give shell
# instructions, executable names, command arguments, or arbitrary destinations.
ENTRIES = {
    "sh4": "sh4/sh4_macw_012.py",
    "road": "road/typed_incidence_012.py",
    "resources": "resources/s8_layout_012.py",
    "navigation": "navigation/native_frontier_012.py",
    "atlas": "atlas/coarse_fea_012.py",
}


def plan(profile):
    stack=list(PROFILES[profile]); out={}
    while stack:
        stage=stack.pop()
        if stage not in out:
            dependencies,inputs,scope=STAGES[stage]
            out[stage]={"after":list(dependencies),"inputs":list(inputs),"scope":scope}
            stack.extend(dependencies)
    return out


def checked_revision(repo, rev):
    need(git(repo,"rev-parse","HEAD").strip()==REVS[rev],"wrong frozen revision "+rev)
    delta=git(repo,"status","--porcelain=v1","--untracked-files=all","--",
              "src","research",":(exclude)research/omega-native-open-blocker-001/omega_absolute_012")
    need(not delta,"source differs from frozen revision "+rev)
    old=repo/TREE/("omega_absolute_"+rev)
    raw=pinned(old/"SHA256-MANIFEST.json",MANIFESTS[rev],data=True)[1]
    records=strict_load(raw)["files"]
    for key,row in records.items():
        need(safe_key(key) and file_record(old/key)[0]==row,"immutable member changed: "+rev+"/"+key)
    return len(records)


def compare(left,right):
    left,right=plain(left),plain(right)
    need(left!=right and all(p.name.endswith(".NON_DRIVABLE") for p in (left,right)),
         "need two independent held directories")
    a,b=tree_inventory(left,output=True),tree_inventory(right,output=True)
    need(a==b,"replay membership or observed SHA differs")
    for key in a["files"]:
        with (left/key).open("rb") as f,(right/key).open("rb") as g:
            for piece in iter(lambda:f.read(1024**2),b""):
                need(piece==g.read(1024**2),"replay bytes differ: "+key)
            need(g.read(1)==b"","extra replay bytes: "+key)
    r=strict_load((left/REPORT).read_bytes())
    need(r["schema"]==SCHEMA and r["release"]==NO_GO and r["gates_promoted"]==[]
         and r["installable"] is False,"not a valid held 012 receipt")
    return {"schema":SCHEMA,"comparison_only":True,"identical_files":len(a["files"]),
            "identical_bytes":sum(x["bytes"] for x in a["files"].values()),
            "receipt_sha256":a["files"][REPORT]["sha256"],"profile":r["profile"],
            "stages":sorted(r["stages"]),"gates_promoted":[],"release":NO_GO}


def detached_display(proof,coarse,held,dest):
    """Hand actual strict MP0 + new FEA to a preview-only output, not H26's roles."""
    need(proof["schema"]=="omega012-h26-viewport-200000-coarse-author-lab-v1"
         and proof["base"]==REVS["011"] and proof["status"]==NO_GO
         and proof["gates_promoted"]==[] and all(proof[x] is False for x in
          ("native_provider","installable","physical_test","native_header_enabled","iso_created"))
         and proof["actual_policy"]["author_display_policy_not_oem"] is True,
         "new display proof not bounded to a laboratory profile")
    need({x.name for x in coarse.iterdir()}=={PAIR_MP0,COARSE_FEA,COARSE_PROOF},
         "unexpected coarse output member")
    inherited={name:pinned(held/name,pin)[0] for name,pin in frozen.PAIR_FILES.items()}
    need(proof["exact_input_fingerprints"]==inherited,"FEA was not compiled on this H26 pair")
    graph_pin,graph=pinned(coarse/PAIR_MP0,GRAPH,data=True)
    need(graph_pin==inherited[PAIR_MP0] and graph_pin==proof["artifacts"][PAIR_MP0]
         and graph==(held/PAIR_MP0).read_bytes(),"coarse display rekeys strict MP0")
    want=proof["artifacts"][COARSE_FEA]
    need(set(proof["artifacts"])=={PAIR_MP0,COARSE_FEA} and want["sha256"]!=FEA,
         "separate coarse candidate was not compiled")
    target,fea=pinned(coarse/COARSE_FEA,want["sha256"],want["bytes"],data=True)
    need(target==want,"actual new FEA differs from compiler output")
    evidence=file_record(coarse/COARSE_PROOF)[0]
    write_new(dest/PAIR_MP0,graph)
    write_new(dest/COARSE_FEA,fea)
    handoff={"strict_graph":GRAPH,"baseline_fea_kept_separate":FEA,
             "actual_private_preview_pair":{PAIR_MP0:graph_pin,COARSE_FEA:target},
             "replacement_for_any_held_H26_role":False,"siemens_media_or_navigation":False,
             "native_header_enabled":False,"coarse_component_receipt":evidence,
             "recipients_scope":"local separated graphical preview only"}
    write_new(dest/"H26-VIEWPORT-HANDOFF-012.json",obj_bytes(handoff))
    return handoff


class Replay:
    def __init__(self,args):
        self.args=args
        self.plan=plan(args.profile)
        names={"repo_011"}
        for row in self.plan.values():
            names.update(row["inputs"])
        need(all(getattr(args,k,None) is not None for k in names),"missing inputs: "+
             ", ".join(k for k in sorted(names) if getattr(args,k,None) is None))
        self.paths={k:plain(getattr(args,k)) for k in names}
        self.repos={k[5:]:v for k,v in self.paths.items() if k.startswith("repo_")}
        if "decoded" in self.paths:
            self.paths["rom"]=self.paths["decoded"]/"addressed_image.bin"
            self.paths["rom_map"]=self.paths["decoded"]/"address_map.json"
        if "toolchain_root" in self.paths:
            self.paths["qemu"]=self.paths["toolchain_root"]/"usr/bin/qemu-system-sh4"
        self.frozen={k:checked_revision(v,k) for k,v in sorted(self.repos.items())}
        self.matrix=pinned(self.repos["011"]/TREE/"omega_absolute_008/release-engineering/ACCEPTANCE-008.json",
                           MATRIX_SHA,data=True)[1]
        m=strict_load(self.matrix)
        need(len(m["gates"])==31 and len(m["historical_crosswalk"])==17
             and m["passed_scoped"]==["B01","D05"] and m["full_release_gates_confirmed"]==0,
             "acceptance scope changed")
        self.lock=strict_load(file_record(LOCK,data=True)[1])
        need(self.lock["schema"]==LOCK_SCHEMA and self.lock["base"]==REVS["011"],"wrong review lock")
        self.code=self.snapshot_code()
        self.inputs=self.snapshot_inputs()
        self.control_files=self.snapshot_controls()

    def snapshot_controls(self):
        return {k:file_record(p)[0] for k,p in
                (("wrapper",__file__),("lock",LOCK),("frozen_011_helper",CODE))}

    def snapshot_inputs(self):
        result={role:pinned(self.paths[role],digest,count)[0]
                for role,(count,digest) in INPUT_FILES.items() if role in self.paths}
        if "modules" in self.paths:
            inv=tree_inventory(self.paths["modules"])
            need(len(inv["directories"])==154 and len(inv["files"])==674
                 and sha(obj_bytes(inv["files"]))==frozen.MODULES,"decoded sections drift")
            result["modules"]={"directories":154,"files":674,"manifest_sha256":frozen.MODULES}
        return result

    def snapshot_code(self):
        result={}
        for stage in sorted(set(self.plan)&ENTRIES.keys()):
            need(stage in self.lock["lanes"],"review lock lacks "+stage)
            row=self.lock["lanes"][stage]
            need(set(row)=={"code","stdout"} and ENTRIES[stage] in row["code"]
                 and set(row["stdout"])=={"proof"} and is_hash(row["stdout"]["proof"]),
                 "unsupported lock row "+stage)
            prefix=ENTRIES[stage].split("/")[0]+"/"
            for key,digest in row["code"].items():
                need(safe_key(key) and key.startswith(prefix) and is_hash(digest),
                     "unreviewed relative tool path")
                result[key]=pinned(CAMPAIGN/key,digest)[0]
        return result

    def env(self):
        env={x:os.environ[x] for x in ("PATH","PYTHONPATH","PYTHONHASHSEED","LANG","LC_ALL","HOME")
             if x in os.environ}
        env.update({"TZ":"UTC","PYTHONDONTWRITEBYTECODE":"1","PYTHONNOUSERSITE":"1","LC_ALL":"C.UTF-8"})
        if "toolchain_root" in self.paths:
            t=self.paths["toolchain_root"]
            env["LD_LIBRARY_PATH"]=os.pathsep.join(str(t/k) for k in
                         ("usr/lib/x86_64-linux-gnu","lib/x86_64-linux-gnu"))
        return env

    def process(self,tool,args,cwd,timeout):
        before=file_record(tool)[0]
        cp=subprocess.run([sys.executable,"-B","-X","pycache_prefix="+str(cwd/"pycache-disabled"),
                           str(tool),*map(str,args)],cwd=cwd,env=self.env(),
                          capture_output=True,timeout=timeout)
        need(before==file_record(tool)[0],"code drift while running "+tool.name)
        return cp

    def child(self,tool,args,cwd,expected,timeout=1500):
        cp=self.process(tool,args,cwd,timeout)
        need(cp.returncode==0,"actual stage refused: "+tool.name+" (exit "+str(cp.returncode)+") "+
             cp.stderr.decode("utf-8","replace")[-500:].strip())
        need(0<len(cp.stdout)<4*1024**2 and sha(cp.stdout)==expected,
             "new receipt differs: "+tool.name+" (observed "+sha(cp.stdout)+")")
        return strict_load(cp.stdout),cp.stdout

    def peer(self,stage,args,work):
        lock=self.lock["lanes"][stage]
        tool=CAMPAIGN/ENTRIES[stage]
        pinned(tool,lock["code"][ENTRIES[stage]])
        proof,raw=self.child(tool,args,work,lock["stdout"]["proof"])
        write_new(work/"exact-stdout.receipt.json",raw)
        return proof

    def h26(self,work):
        old=self.repos["009"]/TREE/"omega_absolute_009"/frozen.FACTORY009
        p=self.paths
        capsule=work/CAPSULE_DIR
        r,raw=self.child(old,("build","--lane","h26","--repo",self.repos["008"],
                             "--h26-zip",p["h26_zip"],"--mf002-zip",p["mf002_zip"],
                             "--output",capsule),work,HELD_H26)
        need(raw==pinned(capsule/H26,HELD_H26,data=True)[1] and r["lane"]=="h26"
             and r["current"]["graph_mp0_sha256"]==GRAPH
             and r["installable"] is False and len(r["roles"])==12
             and {k for k,v in r["roles"].items() if v["this_capsule_binary_held"]}==BASE_HELD,
             "strict H26 identities or roles drifted")
        need(pinned(capsule/MATRIX,MATRIX_SHA,data=True)[1]==self.matrix,"changed inherited gates")
        pair=work/PAIR_DIR
        r2,raw=self.child(old,("prepare-atlas","--capsule",capsule,"--output",pair),work,PAIR_PIN)
        records={n:pinned(pair/n,h)[0] for n,h in frozen.PAIR_FILES.items()}
        need({f.name for f in pair.iterdir()}==set(records)==set(r2["artifacts"])
             and records==r2["artifacts"] and r2["graph_mp0_sha256"]==GRAPH,
             "actual detached pair is not exact strict H26")
        write_new(work/"held-pair.receipt.json",raw)
        return {"capsule_sha256":HELD_H26,"pair_sha256":PAIR_PIN,"strict_graph":GRAPH,
                "physical_s5_basis":116_090,"baseline_fea":FEA,
                "held_roles":sorted(BASE_HELD),"roles":r["roles"]}

    def revision_control(self,work,h26):
        old=self.repos["009"]/TREE/"omega_absolute_009"/frozen.FACTORY009
        source=h26/CAPSULE_DIR
        doc=strict_load(pinned(source/H26,HELD_H26,data=True)[1])
        key=doc["current"]["physical_graph_path"]
        need(safe_key(key),"wrong private H26 member path")
        exact=pinned(source/key,GRAPH,data=True)[1]
        with ZipFile(self.paths["mf002_zip"]) as z:
            need(z.getinfo(OLD_ENTRY).file_size==len(exact),"unexpected earlier graph extent")
            stale=z.read(OLD_ENTRY)
        need(sha(stale)==OLD_GRAPH and stale[69:]==exact[69:] and stale!=exact,
             "control must be a real distinct same-body predecessor")
        with tempfile.TemporaryDirectory(prefix="stale-graph-",dir=work) as td:
            parent=Path(td)
            mixed=parent/"mixed.NON_DRIVABLE"; never=parent/"pair.NON_DRIVABLE"
            shutil.copytree(source,mixed)
            (mixed/key).write_bytes(stale)
            cp=self.process(old,("prepare-atlas","--capsule",mixed,"--output",never),work,90)
            expected=b"capsule schema, claimed scope, or inventory changed"
            need(cp.returncode!=0 and cp.stdout==b"" and expected in cp.stderr and not never.exists(),
                 "real mixed H26 predecessor not rejected at identity check")
        out={"actual_current_graph":GRAPH,"actual_offered_graph":OLD_GRAPH,
             "equal_bytes_from_offset_69":True,"exit_code":cp.returncode,
             "reason":expected.decode("ascii"),"pair_created":False}
        write_new(work/"real-revision-refusal.receipt.json",obj_bytes(out))
        return out

    def run_sh4(self,work,h26):
        r=self.peer("sh4",("--toolchain-root",self.paths["toolchain_root"]),work)
        need(r["base_commit"]==REVS["011"] and r["gates_promoted"]==[]
             and all(r[k] is False for k in ("live_ce_run","live_w32a","oem_input","system_exceptions_tested")),
             "standalone SH-4 reported a different scope")
        return {"vectors":r["vectors"],"fully_matches_documented_macw":r["complete_conformance_observed"],
                "oem_or_ce_executed":False}

    def run_road(self,work,h26):
        p=self.paths
        d=work/ROAD_OUT
        args=("--repo",self.repos["011"],"--original","7186="+str(p["scandinavia"]),
              "--original","7184="+str(p["benelux"]),"--modules",p["modules"],
              "--held-mp0",h26/PAIR_DIR/PAIR_MP0,"--handoff-dir",d)
        r=self.peer("road",args,work)
        editions={entry["edition"]:entry for entry in r["editions"]}
        need(r["base_commit"]==REVS["011"] and r["gates_promoted"]==[]
             and r["permission_bits_written"] is False and r["original_map_bytes_edited"] is False
             and len(editions)==len(r["editions"])==3 and set(editions)=={"7184","7186","strict"},
             "incorrect edition or permission claim in road evidence")
        strict=editions["strict"]
        need(strict["mp0_sha256"]==GRAPH and strict["scoped_aggregate"]["physical_S5"]==116_090
             and strict["strict_typed_incidence_accepted"] is True
             and editions["7184"]["original_iso_sha256"]==self.inputs["benelux"]["sha256"]
             and editions["7186"]["original_iso_sha256"]==self.inputs["scandinavia"]["sha256"],
             "road identity does not match actual strict graph or original inputs")
        plans={k+".NON_DRIVABLE.roles":pinned(d/(k+".NON_DRIVABLE.roles"),
                    row["private_role_plan_sha256"],row["private_role_plan_bytes"])[0]
               for k,row in editions.items()}
        note="HELD-ROLE-RECEIPT-012.json"
        need(set(x.name for x in d.iterdir())==set(plans)|{note}
             and (d/note).read_bytes()==(work/"exact-stdout.receipt.json").read_bytes(),
             "actual typed role handoff bytes changed")
        return {"strict_graph":GRAPH,"strict_physical_s5":strict["scoped_aggregate"]["physical_S5"],
                "scandinavia_strict_completeness":editions["7186"]["strict_typed_incidence_accepted"],
                "private_role_plan_members":plans,"permission_bits_written":False}

    def run_resources(self,work,h26):
        p=self.paths
        d=work/S8_OUT
        r=self.peer("resources",("--repo",self.repos["011"],"--modules",p["modules"],
                         "--original","7184="+str(p["benelux"]),"--original","7186="+str(p["scandinavia"]),
                         "--held",h26/CAPSULE_DIR,"--private-output",d),work)
        admission=r["strict_H26_admission"]
        need(r["base"]==REVS["011"] and r["provider_activated"] is False
             and r["new_author_S8_S9_IOF_IL_PDX_ZONE_roles"]==0 and r["map_or_iso_created"] is False
             and admission["manifest_sha256"]==HELD_H26 and admission["mp0_sha256"]==GRAPH
             and admission["new_S8_S9_rows_emitted"]==0,"author S8 proof escaped hold")
        rows=r["private_decoded_parcel_artifacts"]
        need(rows and all(safe_key(n) and "/" not in n and n.endswith(".raw") for n in rows)
             and set(x.name for x in d.iterdir())==set(rows)|{"RECEIPT.json"},
             "unexpected private decoded parcel members")
        for k,row in rows.items():
            pinned(d/k,row["sha256"],row["bytes"])
        need((d/"RECEIPT.json").read_bytes()==(work/"exact-stdout.receipt.json").read_bytes(),
             "decoded parcel output descriptor differs")
        return {"strict_h26_only_admission":admission,"original_decoded_parcels":rows,
                "new_native_roles":0}

    def run_navigation(self,work,h26):
        p=self.paths
        r=self.peer("navigation",("--repo",self.repos["011"],"--modules",p["modules"],
                          "--original",p["benelux"]),work)
        need(r["base_commit"]==REVS["011"] and r["original_BeNeLux_iso_sha256"]==self.inputs["benelux"]["sha256"]
             and r["gates_promoted"]==[] and all(r[k] is False for k in
                ("native_policy_or_live_provider_executed","native_real_allocator_or_system_context",
                 "route_calculation_or_SetDestination")),"scoped navigation not from exact input or overstated")
        return {"local_component_witnesses":len(r["local_original_components"]),
                "native_route":False,"live_provider":False}

    def run_atlas(self,work,h26):
        p=self.paths
        r=self.peer("atlas",("--repo",self.repos["011"],"--held",h26/PAIR_DIR,
                         "--h26-zip",p["h26_zip"],"--mf002-zip",p["mf002_zip"],
                         "--decoded",p["decoded"],"--modules",p["modules"],"--original",p["benelux"],
                         "--output",work/COARSE),work)
        need(pinned(work/COARSE/COARSE_PROOF,self.lock["lanes"]["atlas"]["stdout"]["proof"],data=True)[1]
             ==(work/"exact-stdout.receipt.json").read_bytes(),"new FEA artifact proof differs from producer")
        lab=r["native_numeric_component"]
        views={(line["camera"],line["nominal_scale"]):line for line in lab["lab_views"]}
        cameras=("kharkiv","pisochyn")
        need(lab["live_surface"] is False and lab["native_full_atlas_frame"] is False
             and lab["stock_numerical_raster"] is True and len(views)==len(lab["lab_views"])==6
             and set(views)=={(c,n) for c in cameras for n in (100000,200000,500000)},
             "coarse display component scope changed")
        for city in cameras:
            active=views[city,200000]
            need(active["earlier_pixel_count"]==0 and active["new_pixel_count"]>0
                 and active["actual_slot_byte"]==4,"target 200000 experiment missing")
            for other in (100000,500000):
                untouched=views[city,other]
                need(untouched["different_pixels"]==0 and
                     untouched["earlier_plane_sha256"]==untouched["new_plane_sha256"],
                     "a non-coarse scale changed")
        return {"new_held_fea":r["artifacts"][COARSE_FEA],"strict_graph":GRAPH,
                "new_pixels_200000":{name:views[name,200000]["new_pixel_count"] for name in cameras},
                "new_rows":r["independent_readback"]["new_records"],
                "native_live_surface":False,"native_full_atlas":False}

    def run_stage(self,stage,work):
        dest=work/stage
        dest.mkdir(mode=0o700)
        if stage=="h26": result=self.h26(dest)
        elif stage=="revision-control": result=self.revision_control(dest,work/"h26")
        elif stage=="display-handoff":
            r=strict_load(pinned(work/"atlas"/COARSE/COARSE_PROOF,
                                  self.lock["lanes"]["atlas"]["stdout"]["proof"],data=True)[1])
            result=detached_display(r,work/"atlas"/COARSE,work/"h26"/PAIR_DIR,dest)
        else: result=getattr(self,"run_"+stage)(dest,work/"h26")
        # Full artist/script outputs belong to the private tree; only hashes and
        # separately reviewed aggregate evidence belong in the public PR.
        if stage in ENTRIES:
            result={"component_receipt_sha256":self.lock["lanes"][stage]["stdout"]["proof"],**result}
        return {"observed":result,"after":self.plan[stage]["after"],"scope":self.plan[stage]["scope"],
                "private_inventory":tree_inventory(dest,output=True)}

    def execute(self,stage):
        stage.mkdir(mode=0o700)
        work=stage/"private.NON_DRIVABLE"
        work.mkdir(mode=0o700)
        seen={}
        pending={}
        with ThreadPoolExecutor(max_workers=self.args.jobs) as pool:
            while set(seen)!=set(self.plan):
                ready=sorted(k for k,v in self.plan.items() if k not in seen and k not in pending.values()
                             and set(v["after"])<=seen.keys())
                for name in ready[:self.args.jobs-len(pending)]:
                    pending[pool.submit(self.run_stage,name,work)]=name
                need(pending,"nonexecutable dependency plan")
                done,_=wait(pending,return_when=FIRST_COMPLETED)
                for task in sorted(done,key=pending.__getitem__):
                    seen[pending.pop(task)]=task.result()
        for st,result in seen.items():
            need(tree_inventory(work/st,output=True)==result["private_inventory"],
                 "a consumer changed upstream products: "+st)
        need(self.snapshot_controls()==self.control_files and self.snapshot_code()==self.code
             and self.snapshot_inputs()==self.inputs,"locked inputs or code changed during execution")
        need(self.frozen=={k:checked_revision(v,k) for k,v in self.repos.items()},"frozen trees changed")
        write_new(stage/MATRIX,self.matrix)
        write_new(stage/"DO-NOT-INSTALL.txt",
                  b"BLOCKER 001 / NO_GO\nRead-only original observations and separate held outputs. No disc or deployment.\n")
        r={"schema":SCHEMA,"profile":self.args.profile,"base_commit":REVS["011"],"release":NO_GO,
              "review_inputs":self.control_files,"reviewed_component_code":self.code,
              "baselines":{k:{"git":REVS[k],"manifest_sha256":MANIFESTS[k],"files":v} for k,v in self.frozen.items()},
              "inputs":self.inputs,"stages":seen,"acceptance":{"groups":31,"historical":17,
               "matrix_sha256":MATRIX_SHA,"scoped_inherited":["B01","D05"],"new_full":0},
              "gates_promoted":[],"same_live_session":False,"native_route":False,
              "media_created":False,"physical_observation":False,"installable":False}
        write_new(stage/REPORT,obj_bytes(r))
        return r


def main(argv=None):
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("plan","run","verify","compare","release-guard"))
    parser.add_argument("--profile",choices=tuple(PROFILES),default="campaign")
    parser.add_argument("--jobs",type=int,choices=(1,2,3),default=2)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--other",type=Path)
    for flag in ("repo-008","repo-009","repo-011","h26-zip","mf002-zip","benelux","scandinavia",
                 "decoded","modules","toolchain-root"):
        parser.add_argument("--"+flag,type=Path)
    a=parser.parse_args(argv)
    try:
        if a.action=="release-guard":
            print(obj_bytes({"release":NO_GO,"installable":False,"media_created":False}).decode("ascii"),end="")
            return 3
        if a.action=="plan":
            print(obj_bytes({"schema":SCHEMA,"profile":a.profile,"stages":plan(a.profile),
                             "required_common_input":"repo_011","release":NO_GO}).decode("ascii"),end="")
            return 0
        need(a.output is not None,"missing output")
        dest=plain(a.output)
        if a.action=="compare":
            need(a.other is not None,"missing second held tree")
            r=compare(dest,a.other)
        else:
            need(dest.name.endswith(".NON_DRIVABLE") and dest.parent.is_dir(),
                 "expected fresh private .NON_DRIVABLE output path")
            if a.action=="run": need(not os.path.lexists(dest),"not overwriting existing output")
            else: need(dest.is_dir(),"no held tree to verify by fresh rebuild")
            run=Replay(a)
            with tempfile.TemporaryDirectory(prefix=".omega012-",dir=dest.parent) as temp:
                stage=Path(temp)/"replay.NON_DRIVABLE"
                r=run.execute(stage)
                if a.action=="run":
                    publish(stage,dest)
                else:
                    r=compare(dest,stage)
                    r["fresh_rebuild_performed"]=True
        print(obj_bytes(r).decode("ascii"),end="")
        return 0
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
        print("OMEGA 012 HOLD: "+str(e),file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
