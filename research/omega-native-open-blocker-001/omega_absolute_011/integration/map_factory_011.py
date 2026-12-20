#!/usr/bin/env python3
"""Compose pinned laboratory stages into a private, non-installable OMEGA 011 replay."""

from argparse import ArgumentParser
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

TREE = Path("research/omega-native-open-blocker-001")
HERE = Path(__file__).resolve().parent
CAMPAIGN = HERE.parent
LOCK_FILE = HERE / "LANE-PINS-011.json"
REVS = {
    "008": "bb77e78e59eed93179345b1d4cd2a11f5c69a387",
    "009": "8768613593da0e81b8aa71d5d656eb06712d28c3",
    "010": "8f8da17b0b6a5df0e9b2c189e4860fc991714601",
}
MANIFESTS = {
    "008":"978bee01d0ba2b81a94bbd49b21ec2fd64a7b77ad4e3ebd3ac2da14c5de7558b",
    "009":"e44a79e925909ce08bdde959c798cb220e83631ba87c1da3fd400ff8407516bb",
    "010":"5471c8bd266d0e96fb37442ddb679c369f6c208e08f23b31b832f5d48c53684c",
}
SCHEMA = "omega011-composed-lab-replay-v1"
NO_GO = "BLOCKER 001 / NO_GO"
MATRIX = "ACCEPTANCE-008-FROZEN.json"
MATRIX_SHA = "02445f3766d6b49f6b1e1408c6c8fecb08bb7935cb3bf027fbc2dc07084dc965"
REPORT = "FULL-CHAIN-011.json"
FACTORY009 = "release-engineering/map_factory_009.py"
H26_REPORT = "FULL-CHAIN-009.json"
H26_CAPSULE = "e1c91063d59abf4749d0c998e1da2b7e4da6ff12c7ac87fa574b53b68f48b917"
PAIR_RECEIPT = "231fa5114d07ef91a81435e56a15f749315e881820707a48a40eea6506f4d6cd"
PAIR_MP0 = "GEO-BASIS.NON_DRIVABLE.mp0lab"
PAIR_FEA = "GRAPH-DISPLAY.NON_DRIVABLE.fealab"
PAIR_PIN = "GRAPH-DISPLAY-RECEIPT.json"
MF005 = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
FEA = "26f07286a00963867ea1ed057cc3c73ca1532f47c7c5ea0a9b22136ed78b8119"
PAIR_FILES = {
    PAIR_MP0: MF005, PAIR_FEA: FEA,
    PAIR_PIN: "7ba008dec810349ab1a9155248c4692b4cb746f2a608a087db309f26d810c292",
}
ROLES = ("MP0","RT","FEA","PDX","RD","CTY","RL","IOF","IL","CT","CL","ZONE.CFG")
HELD = set(ROLES)-{"PDX","IOF","IL","ZONE.CFG"}
INPUT_FILES = {
    "h26_zip": (18791506, "a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"),
    "mf002_zip": (11637626, "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"),
    "benelux": (281085952, "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"),
    "rom": (17874468, "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"),
    "rom_map": (100153, "e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738"),
    "historic_turns": (147712, "7a059a463587b557edb51eb01344bff0037227134bd127d7f71e760fcf0a8ad0"),
    "qemu": (13965728, "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd"),
}
MODULES = "284a6230a1a03167fc3d7d9b3782296e0d7d6e2a306948054d4e4e3c0386e0fb"

# The dependency plan is data emitted by the runner, not a command file it accepts.
# Dependencies below are actual file handoffs. Shared pins alone do not imply an edge.
STAGES = {
    "h26": ((), ("repo_008","repo_009","h26_zip","mf002_zip"),
            "exact held H26 and separate MP0/FEA pair"),
    "sh4": ((), ("toolchain_root",), "generic author-written CPU conformance, no Windows CE"),
    "road": (("h26",), ("repo_009","h26_zip","mf002_zip","modules","historic_turns"),
             "conservative local-cost MP0 on new physical keys; no route permission"),
    "resources": (("h26",), ("h26_zip",),
                  "authored address intermediate; preserve the original H26 identity"),
    "atlas": (("h26",), ("benelux","decoded","modules","toolchain_root"),
              "optical and/or component graphics, not live CDFS or Atlas"),
    "navigation": ((), ("benelux","modules"),
                   "original stock navigation components, not a live destination or route"),
    "cross-profile": (("road","resources"), (), "actual changed MP0 must not query the old H26 address index"),
}
PROFILES = {
    "campaign": ("sh4","cross-profile","atlas","navigation"),
    "compiler": ("cross-profile",),
    "visual": ("atlas",),
    "road": ("road",),
    "resources": ("resources",),
    "architecture": ("sh4",),
    "navigation": ("navigation",),
    "held": ("h26",),  # smoke-test/prepare the shared dependency, not new evidence
}
ENTRYPOINTS = {
    "sh4":"sh4/sh4_conformance_011.py",
    "road":"road/cost_conservative_011.py",
    "resources":"resources/author_address_index_011.py",
    "atlas":"atlas/optical_atlas_011.py",
    "navigation":"navigation/native_successor_011.py",
}
RECEIPTS = {
    "sh4":{"conformance"},
    "road":{"generic-four-build","generic-four-verify","generic-four-native","strict-build","strict-verify","generic-four-turn-witness"},
    "resources":{"build","verify","lookup-cyrillic","lookup-latin","lookup-duplicate","lookup-pisochyn"},
    "atlas":{"optical","atlas"},
    "navigation":{"original"},
}


class Refused(ValueError):
    """A stated prerequisite or boundary was not met."""


def need(ok, why):
    if not ok:
        raise Refused(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def obj_bytes(x):
    return (json.dumps(x,sort_keys=True,ensure_ascii=True,allow_nan=False,indent=2)+"\n").encode("ascii")


def strict_load(data):
    def pairs(ps):
        d = {}
        for k,v in ps:
            need(k not in d,"duplicate JSON key")
            d[k]=v
        return d
    def constant(s):
        raise Refused("nonfinite JSON")
    ans = json.loads(data, object_pairs_hook=pairs, parse_constant=constant)
    need(type(ans) is dict,"expected JSON object")
    return ans


def is_hash(x):
    return isinstance(x,str) and re.fullmatch(r"[0-9a-f]{64}",x) is not None


def plain(path):
    p = Path(os.path.abspath(path))
    need(not any(a.is_symlink() for a in (p,*p.parents)), "symlink boundary refused")
    return p


def safe_key(path):
    return isinstance(path,str) and len(path)<350 and all(
        q not in (".","..") and re.fullmatch(r"[A-Za-z0-9_.+-]{1,160}",q)
        for q in path.split("/")
    )


def file_record(path, maximum=2**22, *, data=False):
    p = plain(path)
    fd = os.open(p, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    count = 0
    h = hashlib.sha256()
    raw = bytearray() if data else None
    with os.fdopen(fd,"rb") as f:
        first = os.fstat(f.fileno())
        need(stat.S_ISREG(first.st_mode) and first.st_nlink == 1 and first.st_size <= maximum,
             "expected bounded unique ordinary file: " + p.name)
        for block in iter(lambda:f.read(1024**2),b""):
            h.update(block)
            count += len(block)
            need(count <= maximum, "file exceeded size bound: " + p.name)
            if data:
                raw.extend(block)
        last = os.fstat(f.fileno())
        need((first.st_size,first.st_mtime_ns,first.st_ctime_ns)==
             (count,last.st_mtime_ns,last.st_ctime_ns),"concurrent input change: "+p.name)
    return {"bytes":count,"sha256":h.hexdigest()}, (bytes(raw) if data else None)


def pinned(path, digest, size=None, *, data=False):
    row, raw = file_record(path, size if size is not None else 2**22,data=data)
    need(row["sha256"]==digest and (size is None or row["bytes"]==size),"pin mismatch: "+Path(path).name)
    return row, raw


def tree_inventory(root, *, exclude=(), output=False):
    root=plain(root)
    need(root.is_dir(),"missing ordinary tree")
    dirs=[]; files={}
    for p in sorted(root.rglob("*")):
        key=p.relative_to(root).as_posix()
        need(len(dirs)+len(files)<3000 and safe_key(key) and not p.is_symlink(),
             "unsupported member in replay tree")
        if key in exclude:
            continue
        if p.is_dir():
            dirs.append(key)
        else:
            if output:
                need(p.suffix.lower() not in {".iso",".cue",".img",".nrg"},
                     "optical image outside laboratory replay scope")
            files[key]=file_record(p,128*1024**2)[0]
    return {"directories":dirs,"files":files}


def git(repo,*args):
    return subprocess.check_output(
        ["git","--no-replace-objects","--no-optional-locks","-C",str(repo),"-c","core.fsmonitor=false",*args],
        text=True,stderr=subprocess.PIPE,timeout=45
    )


def checked_revision(repo, rev):
    need(git(repo,"rev-parse","HEAD").strip()==REVS[rev],"wrong repository revision: "+rev)
    need(not git(repo,"status","--porcelain=v1","--untracked-files=all","--","src","research",
                 ":(exclude)research/omega-native-open-blocker-001/omega_absolute_011"),
         "working data differs from immutable base: "+rev)
    tick = repo/TREE/("omega_absolute_"+rev)
    raw=pinned(tick/"SHA256-MANIFEST.json",MANIFESTS[rev],data=True)[1]
    records=strict_load(raw)["files"]
    for key,row in records.items():
        need(safe_key(key) and file_record(tick/key)[0]==row,
             "immutable campaign evidence drift in "+rev)
    return len(records)


def plan(profile):
    pending=set(PROFILES[profile]); chosen={}
    while pending:
        stage=pending.pop()
        if stage not in chosen:
            parents,inputs,scope=STAGES[stage]
            chosen[stage]={"after":list(parents),"inputs":list(inputs),"scope":scope}
            pending.update(parents)
    return chosen


def publish(stage,dest):
    need(sys.platform.startswith("linux"),"no-replace atomic publication requires Linux")
    fn=getattr(ctypes.CDLL(None,use_errno=True),"renameat2",None)
    need(fn is not None,"no-replace rename unavailable")
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    fn.restype=ctypes.c_int
    if fn(-100,os.fsencode(stage),-100,os.fsencode(dest),1):
        error=ctypes.get_errno()
        raise OSError(error,os.strerror(error))


def write_new(path,data):
    with path.open("xb") as f:
        f.write(data)


def compare(left,right):
    left,right=plain(left),plain(right)
    need(left!=right and left.name.endswith(".NON_DRIVABLE") and right.name.endswith(".NON_DRIVABLE"),
         "need two distinct held replay directories")
    a=tree_inventory(left,output=True)
    b=tree_inventory(right,output=True)
    need(a==b,"directory membership or file hash differs")
    # Byte comparison independent of manifest correctness or hash identity.
    for name in a["files"]:
        with (left/name).open("rb") as lf,(right/name).open("rb") as rf:
            for chunk in iter(lambda:lf.read(1024**2),b""):
                need(chunk==rf.read(1024**2),"byte difference at "+name)
            need(rf.read(1)==b"","unexpected suffix at "+name)
    report=strict_load((left/REPORT).read_bytes())
    need(report["schema"]==SCHEMA and report["release"]==NO_GO and report["gates_promoted"]==[],
         "not a held OMEGA 011 report")
    return {"schema":SCHEMA,"comparison_only":True,"identical_files":len(a["files"]),
            "report_sha256":a["files"][REPORT]["sha256"],"profile":report["profile"],
            "stages":sorted(report["stages"]),"gates_promoted":[],"release":NO_GO}


class Replay:
    def __init__(self,args):
        self.args=args
        self.plan=plan(args.profile)
        inputs={"repo_010"}
        for row in self.plan.values():
            inputs.update(row["inputs"])
        need(all(getattr(args,k,None) is not None for k in inputs),"missing required input: "+
             ", ".join(k for k in sorted(inputs) if getattr(args,k,None) is None))
        self.paths={k:plain(getattr(args,k)) for k in inputs}
        self.repos={k[5:]:v for k,v in self.paths.items() if k.startswith("repo_")}
        if "decoded" in self.paths:
            self.paths["rom"]=self.paths["decoded"]/"addressed_image.bin"
            self.paths["rom_map"]=self.paths["decoded"]/"address_map.json"
        if "toolchain_root" in self.paths:
            self.paths["qemu"]=self.paths["toolchain_root"]/"usr/bin/qemu-system-sh4"
            self.paths["qemu_data"]=self.paths["toolchain_root"]/"usr/share/qemu"
        self.frozen={k:checked_revision(v,k) for k,v in self.repos.items()}
        self.lock=strict_load(file_record(LOCK_FILE,data=True)[1])
        need(self.lock["schema"]=="omega011-reviewed-component-lock-v1" and self.lock["base"]==REVS["010"],
             "wrong component lock")
        self.inherited_matrix=pinned(
            self.repos["010"]/TREE/"omega_absolute_008/release-engineering/ACCEPTANCE-008.json",
            MATRIX_SHA,data=True)[1]
        gates=strict_load(self.inherited_matrix)
        need(len(gates["gates"])==31 and len(gates["historical_crosswalk"])==17
             and gates["passed_scoped"]==["B01","D05"] and gates["full_release_gates_confirmed"]==0,
             "unexpected inherited acceptance scope")
        self.input_rows=self.snapshot_inputs()
        self.lock_row=file_record(LOCK_FILE)[0]
        self.wrapper_row=file_record(__file__)[0]
        self.code_rows=self.snapshot_code()

    def snapshot_inputs(self):
        rows={}
        for role,(size,digest) in INPUT_FILES.items():
            if role in self.paths:
                rows[role]=pinned(self.paths[role],digest,size)[0]
        if "modules" in self.paths:
            t=tree_inventory(self.paths["modules"])
            need(len(t["directories"])==154 and len(t["files"])==674
                 and sha(obj_bytes(t["files"]))==MODULES,"module sector snapshot mismatch")
            rows["modules"]={"directories":154,"files":674,"manifest_sha256":MODULES}
        if "qemu_data" in self.paths:
            need(self.paths["qemu_data"].is_dir(),"missing QEMU data directory")
        return rows

    def snapshot_code(self):
        code={}
        for stage in sorted(set(self.plan)-{"h26","cross-profile"}):
            need(stage in self.lock["lanes"],"profile has an unfrozen lane: "+stage)
            row=self.lock["lanes"][stage]
            required=RECEIPTS[stage]
            need(set(row)=={"code","stdout"} and ENTRYPOINTS[stage] in row["code"]
                 and set(row["stdout"])==required and all(is_hash(v) for v in row["stdout"].values()),
                 "incomplete reviewed lane contract: "+stage)
            prefix=ENTRYPOINTS[stage].split("/")[0]+"/"
            for name,digest in row["code"].items():
                need(safe_key(name) and name.startswith(prefix) and is_hash(digest),"unexpected tool path")
                code[name]=pinned(CAMPAIGN/name,digest)[0]
        return code

    def env(self):
        # Keep the licensed Python dependencies supplied by the operator;
        # no credentials, auth config or unrelated process state handed to children.
        env={k:os.environ[k] for k in ("PATH","PYTHONPATH","PYTHONHASHSEED","LANG","LC_ALL","HOME")
             if k in os.environ}
        env.update({"TZ":"UTC","PYTHONDONTWRITEBYTECODE":"1","PYTHONNOUSERSITE":"1",
                    "LC_ALL":"C.UTF-8"})
        if "toolchain_root" in self.paths:
            t=self.paths["toolchain_root"]
            env["LD_LIBRARY_PATH"]=os.pathsep.join(str(t/q) for q in
                         ("usr/lib/x86_64-linux-gnu","lib/x86_64-linux-gnu"))
        return env

    def child(self,script,argv,work,expected=None,timeout=720):
        before=file_record(script)[0]
        cp=subprocess.run([sys.executable,"-B","-X","pycache_prefix="+str(work/"isolated-pycache"),
                           str(script),*map(str,argv)],cwd=work,env=self.env(),
                          capture_output=True,timeout=timeout)
        need(cp.returncode==0,"component refused: "+script.name+" (exit "+str(cp.returncode)
             +") "+cp.stderr.decode("utf-8","replace")[-420:].strip())
        need(before==file_record(script)[0] and 0<len(cp.stdout)<4*1024**2,
             "component output or code changed: "+script.name)
        digest=sha(cp.stdout)
        need(expected in (None,digest),"new receipt differs: "+script.name+" ("+digest+")")
        return strict_load(cp.stdout),cp.stdout

    def new(self,stage,label,argv,work,entry=None,timeout=720):
        lock=self.lock["lanes"][stage]
        entry=entry or ENTRYPOINTS[stage]
        script=CAMPAIGN/entry
        pinned(script,lock["code"][entry])
        receipt,raw=self.child(script,argv,work,lock["stdout"][label],timeout)
        write_new(work/(label+".receipt.json"),raw)
        return receipt

    def h26(self,work):
        tool=self.repos["009"]/TREE/"omega_absolute_009"/FACTORY009
        p=self.paths
        out=work/"h26.NON_DRIVABLE"
        receipt,raw=self.child(tool,("build","--lane","h26","--repo",self.repos["008"],
          "--h26-zip",p["h26_zip"],"--mf002-zip",p["mf002_zip"],"--output",out),work,H26_CAPSULE)
        need(raw==pinned(out/H26_REPORT,H26_CAPSULE,data=True)[1] and
             receipt["lane"]=="h26" and receipt["installable"] is False
             and receipt["current"]["graph_mp0_sha256"]==MF005
             and set(k for k,v in receipt["roles"].items() if v["this_capsule_binary_held"])==HELD
             and set(receipt["roles"])==set(ROLES),"wrong fresh H26 role inventory")
        need(pinned(out/MATRIX,MATRIX_SHA,data=True)[1]==self.inherited_matrix,
             "frozen matrix did not survive fresh build")
        pair=work/"pair.NON_DRIVABLE"
        handoff,raw=self.child(tool,("prepare-atlas","--capsule",out,"--output",pair),work,PAIR_RECEIPT)
        pins={name:pinned(pair/name,h)[0] for name,h in PAIR_FILES.items()}
        need(set(x.name for x in pair.iterdir())==set(pins) and pins==handoff["artifacts"]
             and handoff["source_capsule_manifest_sha256"]==H26_CAPSULE,"wrong actual H26 handoff")
        write_new(work/"pair.receipt.json",raw)
        return {"capsule_manifest":H26_CAPSULE,"pair_receipt":PAIR_RECEIPT,
                "graph":MF005,"fea":FEA,"roles":receipt["roles"],"count_held":len(HELD)}

    def run_sh4(self,work,h26_dir):
        proof=self.new("sh4","conformance",("--toolchain-root",self.paths["toolchain_root"]),work)
        need(proof["oem_bytes_used"] is False and proof["live_ce_or_filesys"] is False and
             proof["exception_paths_tested"] is False and proof["acceptance_gates_promoted"]==[],
             "architecture test exceeded authored scope")
        return {"original_comparison_words":proof["original_compared_result_words"],
                "documented_word_matches":proof["original_documented_matches"],
                "whole_cpu_conformance_observed":proof["complete_conformance_observed"],
                "live_ce_session":False,"w32a_registered":False}

    def run_road(self,work,h26_dir):
        p=self.paths
        args=("--repo",self.repos["010"],"--repo-009",self.repos["009"],
              "--exact-h26",p["h26_zip"],"--archive",p["mf002_zip"],"--modules",p["modules"],
              "--candidate",h26_dir/"pair.NON_DRIVABLE"/PAIR_MP0)
        products={}
        for profile in ("generic-four","strict"):
            out=work/(profile+".NON_DRIVABLE")
            actions = ("build","verify","native") if profile=="generic-four" else ("build","verify")
            results={action:self.new("road",profile+"-"+action,
                     (action,*args,"--profile",profile,"--output",out),work) for action in actions}
            name = "MAP-S10-COST.NON_DRIVABLE.mp0lab" if profile=="generic-four" else "MAP-EXACT.NON_DRIVABLE.mp0lab"
            product=file_record(out/name,16*1024**2)[0]
            v=results["verify"]
            need(all(q["profile"]==profile and q["mp0_sha256"]==product["sha256"] for q in results.values()),
                 "road readback was not bound to actual revision")
            need(v["s7_records"]==44_204 and v["physical_atom_copies"]==116_090
                 and v["logical_source_atoms"]==114_653 and v["no_release_resources_attached"] is True,
                 "road readback lost held scope or original structural identities")
            products[profile]={"binary":product,"curves":v["shaped_s5"],"physical_s5":v["physical_s5"],
                               "cross_resource_loaded":False}
        need(products["generic-four"]["binary"]["sha256"]!=MF005 and
             products["strict"]["binary"]["sha256"]==MF005 and products["strict"]["curves"]==0,
             "road profile identity drift")
        turn_out=work/"structural-turns.NON_DRIVABLE"
        tracks=self.new("road","generic-four-turn-witness",("turn-witness",*args,
                "--profile","generic-four","--output",work/"generic-four.NON_DRIVABLE",
                "--historic-turns",p["historic_turns"],"--turn-output",turn_out),work)
        need(tracks["mp0_sha256"]==products["generic-four"]["binary"]["sha256"]
             and tracks["proves_only_structural_identities"] is True
             and tracks["unresolved_access_remains_unresolved"] is True
             and tracks["counts"]["paths"]==1293,"structural turn reissue was not bound to new MP0")
        ledger=pinned(turn_out/"TURNS-COST.NON_DRIVABLE.private.jsonl",
                      tracks["private_ledger_sha256"])[0]
        return {"donor_graph":MF005,"emitted_graphs":products,"carried_h26_addresses_or_fea":False,
                "reissued_structural_turns":{"counts":tracks["counts"],"ledger":ledger},
                "locally_checked_cost_is_not_route_cost":True,"navigation_authorized":False}

    def run_resources(self,work,h26_dir):
        p=self.paths
        out=work/"address-source.NON_DRIVABLE.address"
        args=("--repo",self.repos["010"],"--h26",p["h26_zip"],
              "--capsule",h26_dir/"h26.NON_DRIVABLE","--output",out)
        built=self.new("resources","build",("build",*args),work)
        echoed=self.new("resources","verify",("verify",*args),work)
        need(built==echoed and built["input_sha256"]["graph"]==MF005
             and built["native_files_emitted"]==[] and built["native_provider_executed"] is False
             and built["vehicle_arrival_inferred"] is False,"address source scope or revision changed")
        db=built["private_output"]
        need(db["file"]=="AUTHOR-ADDRESS.NON_DRIVABLE.sqlite3"
             and set(x.name for x in out.iterdir())=={db["file"],"AUTHOR-ADDRESS-INDEX-011.json"},
             "extra address output outside held scope")
        product=pinned(out/db["file"],db["sha256"],db["size"])[0]
        pinned(out/"AUTHOR-ADDRESS-INDEX-011.json",self.lock["lanes"]["resources"]["stdout"]["build"])
        details={}
        for label,city,street,value,status,count in (
              ("cyrillic","KHARKIV","KOSMICHNA","23А","unique_source_claim",1),
              ("latin","KHARKIV","KOSMICHNA","23A","not_found",0),
              ("duplicate","KHARKIV","KOSMICHNA","23","multiple_source_claims",4),
              ("pisochyn","PISOCHYN","AHRARNYI PROVULOK","1","unique_source_claim",1)):
            q=self.new("resources","lookup-"+label,("lookup","--output",out,"--graph-sha256",MF005,
                    "--city",city,"--street",street,"--number",value),work)
            need(q["graph_sha256"]==MF005 and q["resolve"]==status and len(q["claims"])==count
                 and q["native_route_or_arrival"] is False,"literal author lookup failed on actual output")
            details[label]={"result":status,"matches":count}
        return {"source_graph":MF005,"native_address_provider":False,
                "actual_sqlite":product,"staged_claims":built["dispositions_and_compilation"]["mapped"],
                "unique_keys":built["dispositions_and_compilation"]["unique_exact_address_labels"],
                "actual_lookups":details}

    def run_atlas(self,work,h26_dir):
        p=self.paths
        common=("--repo",self.repos["010"],"--original",p["benelux"],
                "--qemu",p["qemu"],"--qemu-data",p["qemu_data"])
        optical=self.new("atlas","optical",common,work,"atlas/optical_media_011.py")
        view_dir=work/"views.private"
        paper=self.new("atlas","atlas",(*common,"--decoded",p["decoded"],"--modules",p["modules"],
                  "--held",h26_dir/"pair.NON_DRIVABLE","--private-png-dir",view_dir),work,timeout=1500)
        orig,held=paper["original"],paper["held"]
        need(optical["original_sha256"]==orig["source_sha256"]==self.input_rows["benelux"]["sha256"]
             and optical["pristine_qemu"] is True and optical["live_cdfs"] is False
             and held["graph_sha256"]==MF005 and held["fea_sha256"]==FEA
             and all(paper[name] is False for name in
                 ("live_atlas_frame","cid","gfx_or_gwes_surface_created","cdfs_mounted","live_file_service"))
             and paper["gates_promoted"]==[],"original/held or Atlas scope drift")
        indexed={}
        for row in orig["views"]+held["views"]:
            name=row["camera_name"]
            need(safe_key(name) and "/" not in name and name not in indexed,"invalid view name")
            png=pinned(view_dir/(name+".private.png"),row["png_sha256"])[0]
            indexed[name]={"pixels_changed":row["lab_plane_changed_pixels"],"level":row["level"],"png":png}
        need({p.name for p in view_dir.iterdir()}=={n+".private.png" for n in indexed}
             and {v["level"] for v in orig["views"]}==set(range(4)),"graphic artifact membership changed")
        return {"held_graph":MF005,"held_fea":FEA,"live_system_surface":False,"live_atlas_frame":False,
                "optical_reads":len(optical["transport"]["read_operations"]),
                "views":indexed}

    def run_navigation(self,work,h26_dir):
        p=self.paths
        witness=self.new("navigation","original",("--repo",self.repos["010"],"--modules",p["modules"],
                                          "--original",p["benelux"]),work)
        need(witness["original_BeNeLux_iso_sha256"]==self.input_rows["benelux"]["sha256"]
             and witness["system_services_or_route_policy_globals_executed"] is False
             and witness["route_calculation_or_physical_acceptance"] is False
             and witness["new_gates_promoted"]==[],"cross-revision or out-of-scope navigation")
        return {"original_media":self.input_rows["benelux"],"live_destination":False,"native_route":False,
                "local_stock_records":witness["scoped_partial_native_candidate_records"],
                "typed_cross_parcel_pairs":len(witness["typed_original_cross_parcel_stitches"])}

    def cross_profile(self,root,work):
        actual=work/"road/generic-four.NON_DRIVABLE/MAP-S10-COST.NON_DRIVABLE.mp0lab"
        identity=file_record(actual,16*1024**2)[0]["sha256"]
        need(identity!=MF005,"cross-profile control needs a distinct real graph")
        script=CAMPAIGN/ENTRYPOINTS["resources"]
        pinned(script,self.lock["lanes"]["resources"]["code"][ENTRYPOINTS["resources"]])
        cp=subprocess.run([sys.executable,"-B",str(script),"lookup",
            "--output",str(work/"resources/address-source.NON_DRIVABLE.address"),
            "--graph-sha256",identity,"--city","KHARKIV","--street","KOSMICHNA","--number","23А"],
            cwd=root,env=self.env(),capture_output=True,timeout=45)
        expected=b"Address011 rejected: query requests other physical MP0 revision\n"
        need(cp.returncode==2 and cp.stdout==b"" and cp.stderr==expected,
             "generated incompatible graph was not rejected by actual address consumer")
        return {"actual_offered_graph":identity,"actual_required_graph":MF005,
                "exit":cp.returncode,"output_rows_emitted":False,"observed":cp.stderr.decode().strip()}

    def run_stage(self,name,work):
        root=work/name
        root.mkdir(mode=0o700)
        if name=="cross-profile":
            details=self.cross_profile(root,work)
        else:
            method=self.h26 if name=="h26" else getattr(self,"run_"+name)
            details=method(root) if name=="h26" else method(root,work/"h26")
        return {"scope":self.plan[name]["scope"],"after":self.plan[name]["after"],
                "observed":details,"products":tree_inventory(root,output=True)}

    def execute(self,stage):
        stage.mkdir(mode=0o700)
        work=stage/"private.NON_DRIVABLE"
        work.mkdir(mode=0o700)
        seen={}
        pending={}
        with ThreadPoolExecutor(max_workers=self.args.jobs) as jobs:
            while set(seen)!=set(self.plan):
                queued=set(pending.values())
                ready=sorted(k for k,v in self.plan.items() if k not in seen and k not in queued and
                             set(v["after"])<=seen.keys())
                for name in ready[:self.args.jobs-len(pending)]:
                    pending[jobs.submit(self.run_stage,name,work)]=name
                need(pending,"impossible stage dependency graph")
                finished,_=wait(pending,return_when=FIRST_COMPLETED)
                for job in sorted(finished,key=pending.__getitem__):
                    seen[pending.pop(job)]=job.result()
        for name,row in seen.items():
            need(tree_inventory(work/name,output=True)==row["products"],"an upstream product changed: "+name)
        need(self.snapshot_code()==self.code_rows and file_record(LOCK_FILE)[0]==self.lock_row
             and file_record(__file__)[0]==self.wrapper_row,"code or lock changed during replay")
        need(self.snapshot_inputs()==self.input_rows,"input changed during replay")
        need(self.frozen=={k:checked_revision(v,k) for k,v in self.repos.items()},"base changed")
        write_new(stage/MATRIX,self.inherited_matrix)
        write_new(stage/"DO-NOT-INSTALL.txt",
                  b"BLOCKER 001 / NO_GO\nSeparate detached laboratory stages. No disc or deployment.\n")
        result={
            "schema":SCHEMA,"profile":self.args.profile,"basis":REVS["010"],"release":NO_GO,
            "toolchain_wrapper":self.wrapper_row,"review_lock":self.lock_row,"reviewed_lane_tools":self.code_rows,
            "inherited_acceptance":{"sha256":MATRIX_SHA,"grouped_criteria":31,"former_gates":17,
                                    "scoped_inherited":["B01","D05"],"full_release_gates":0},
            "frozen_baselines":{rev:{"commit":REVS[rev],"manifest_sha256":MANIFESTS[rev],
                                       "members":count} for rev,count in self.frozen.items()},
            "source_inputs":self.input_rows,"stages":seen,"gates_promoted":[],
            "native_same_session":False,"physical_observation":False,"media_or_iso_created":False,
            "native_route":False,"installable":False,
        }
        write_new(stage/REPORT,obj_bytes(result))
        return result


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("plan","run","verify","compare","release-guard"))
    p.add_argument("--profile",choices=tuple(PROFILES),default="campaign")
    p.add_argument("--output",type=Path)
    p.add_argument("--other",type=Path)
    p.add_argument("--jobs",type=int,choices=(1,2,3,4),default=2)
    for flag in ("repo-008","repo-009","repo-010","h26-zip","mf002-zip","benelux","modules","decoded","toolchain-root","historic-turns"):
        p.add_argument("--"+flag,type=Path)
    a=p.parse_args(argv)
    try:
        if a.action=="release-guard":
            print(obj_bytes({"release":NO_GO,"installable":False,"media_created":False}).decode(),end="")
            return 3
        if a.action=="plan":
            print(obj_bytes({"schema":SCHEMA,"profile":a.profile,"stages":plan(a.profile),
                            "required_common_input":"repo_010","release":NO_GO}).decode(),end="")
            return 0
        need(a.output is not None,"missing output")
        destination=plain(a.output)
        if a.action=="compare":
            need(a.other is not None,"need second replay tree")
            print(obj_bytes(compare(destination,a.other)).decode(),end="")
            return 0
        need(destination.name.endswith(".NON_DRIVABLE") and destination.parent.is_dir(),
             "need held output path under an existing directory")
        if a.action=="run":
            need(not os.path.lexists(destination),"will not overwrite an existing result")
        else:
            need(destination.is_dir(),"no pinned result to verify")
        job=Replay(a)
        with tempfile.TemporaryDirectory(prefix=".omega011-",dir=destination.parent) as td:
            produced=Path(td)/"replay.NON_DRIVABLE"
            result=job.execute(produced)
            if a.action=="run":
                publish(produced,destination)
            else:
                result=compare(destination,produced)
                result["fresh_rebuild_performed"]=True
        print(obj_bytes(result).decode(),end="")
        return 0
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
        print("OMEGA 011 HOLD: "+str(e),file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
