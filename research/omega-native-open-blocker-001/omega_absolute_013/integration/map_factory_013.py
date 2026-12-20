#!/usr/bin/env python3
"""Replay independently bounded OMEGA 013 components, with the strict H26 roles held."""
from argparse import ArgumentParser
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types

# Exact predecessor file mechanics; no old campaign entrypoint is run.
HERE = Path(__file__).resolve().parent
CAMPAIGN = HERE.parent
TREE = Path("research/omega-native-open-blocker-001")
BASE = "ba7a065e29b121d5e3042fecd96a658ebe558119"
OLD_HELPER = CAMPAIGN.parent / "omega_absolute_012/integration/map_factory_012.py"
HELPER_SHA = "96796e7d8d0f83e1c76431fbebb647bd5588c38b9b1fef44e06b516ba61fe314"
LOCK = HERE / "LANE-PINS-013.json"
LOCK_SCHEMA = "omega013-fixed-entrypoint-lock-v1"
raw = OLD_HELPER.read_bytes()
if hashlib.sha256(raw).hexdigest() != HELPER_SHA:
    raise SystemExit("OMEGA 013 HOLD: frozen 012 integration helper differs")
old = types.ModuleType("omega012_frozen_file_transactions")
old.__file__ = str(OLD_HELPER)
exec(compile(raw, str(OLD_HELPER), "exec"), old.__dict__)
symbols = ("Refused", "need", "sha", "obj_bytes", "strict_load", "is_hash",
           "plain", "safe_key", "file_record", "pinned", "tree_inventory", "git",
           "publish", "write_new", "NO_GO", "MATRIX", "MATRIX_SHA", "GRAPH", "FEA",
           "CAPSULE_DIR", "PAIR_DIR", "PAIR_MP0", "PAIR_FEA", "COARSE", "COARSE_FEA",
           "COARSE_PROOF", "OLD_GRAPH", "BASE_HELD")
globals().update({k: getattr(old, k) for k in symbols})

REVS = {**old.REVS, "012": BASE}
MANIFESTS = {**old.MANIFESTS, "012": "94d2a11717667892c38f1a6f9073b6a5da4cba8f5fe828372a78592f97ac086a"}
SCHEMA = "omega013-held-functional-convergence-v1"
REPORT = "FULL-CHAIN-013.json"
PRIVATE = "private.NON_DRIVABLE"
ROLE_BINDINGS = "H26-GRAPHICS-BINDINGS-013.json"
ORIGINAL_MP0 = "5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a"
ORIGINAL_MP0_NAME = "BNLZ.MP0"
ORIGINAL_MP0_BYTES = 87_005_344
ORIGINAL_MP0_LBA = 68_685
SECTOR = 2048
PHYSICAL_PINS = {
    "PHYSICAL-012.uk.md": "1387a94573fd6fedf36120b70be0f44daac97cac8e83949e860b6d5d6149d010",
    "OWNER-RESULT-012.uk.md": "fa5e73422f5426d9709ac233366c01ab36e5ecf6eb5f7a04172268795020cac5",
}
INPUT_FILES = {k:v for k,v in old.INPUT_FILES.items() if k != "scandinavia"}
ENTRY = {
    "sh4": "sh4/sh4_fpu_013.py",
    "storage": "storage/guest_optical_013.py",
    "road": "road/turn_delta_013.py",
    "resources": "resources/s8_author_013.py",
    "navigation": "navigation/native_indexed_frontier_013.py",
}
EXTRA = {
    "sh4": {"banks": "sh4/sh4_fpu_banks_013.py"},
    "road": {"cascade": "road/cascade_013.py"},
}
STAGES = {
    "h26": ((), ("repo_008", "repo_009", "h26_zip", "mf002_zip"),
            "strict held H26, unchanged 116090 S5 and eight held resource roles"),
    "revision-control": (("h26",), ("repo_009", "mf002_zip"),
                         "actual older same-body MP0 rejected by identity, not by extent"),
    "sh4": ((), ("toolchain_root", "comparison_root"),
            "standalone authored architecture conformance; no OEM or Windows CE"),
    "storage": ((), ("benelux", "decoded", "modules", "toolchain_root", "sh4cc_root"),
                "original read-only transport and bounded stock functional stages; no live file service or Atlas"),
    "road": (("h26",), ("benelux", "modules"),
             "local causal comparisons and exact strict H26 boundary; no route authoring from unknown semantics"),
    "resources": (("h26",), ("modules",),
                  "source-witness-driven noninstallable address fixture and exact H26 admission boundary"),
    "navigation": ((), ("benelux", "modules"),
                   "original stock scoped navigation state; neither destination nor live routing"),
    "original-binding": (("storage", "road", "navigation"), ("benelux",),
                         "independent byte verification of guest MP0 windows against exact original road/navigation input"),
    "coarse-baseline": (("h26",), ("repo_011", "h26_zip", "mf002_zip", "benelux", "decoded", "modules"),
                        "recompile the inherited exact 012 layer only for a physical dependency in the separated preview"),
    "graphics-binding": (("h26", "coarse-baseline"), (),
                          "copy and resolve the real exact H26/FEA 200k preview separately; no H26 role replaced"),
}
PROFILES = {
    "campaign": ("revision-control", "sh4", "resources", "original-binding", "graphics-binding"),
    "compiler": ("revision-control", "road", "resources", "graphics-binding"),
    "held": ("revision-control",),
    "architecture": ("sh4",),
    "storage": ("storage",),
    "road": ("road",),
    "resources": ("resources",),
    "navigation": ("navigation",),
    "visual": ("graphics-binding",),
}


def plan(profile):
    todo = list(PROFILES[profile])
    result = {}
    while todo:
        stage = todo.pop()
        if stage not in result:
            parents, inputs, scope = STAGES[stage]
            result[stage] = {"after": list(parents), "inputs": list(inputs), "scope": scope}
            todo.extend(parents)
    return result


def check_revision(repo, rev):
    need(git(repo, "rev-parse", "HEAD").strip() == REVS[rev], "wrong frozen revision " + rev)
    delta = git(repo, "status", "--porcelain=v1", "--untracked-files=all", "--",
                "src", "research", ":(exclude)research/omega-native-open-blocker-001/omega_absolute_013")
    need(not delta, "publication/predecessor source drift in " + rev)
    stage = repo / TREE / ("omega_absolute_" + rev)
    _, body = pinned(stage / "SHA256-MANIFEST.json", MANIFESTS[rev], data=True)
    rows = strict_load(body)["files"]
    for name, record in sorted(rows.items()):
        need(safe_key(name) and file_record(stage / name)[0] == record,
             "predecessor member differs: " + rev + "/" + name)
    return len(rows)


def held_report(root):
    root = plain(root)
    r = strict_load(file_record(root / REPORT, data=True)[1])
    need(r.get("schema") == SCHEMA and r.get("base_commit") == BASE and r.get("release") == NO_GO
         and r.get("gates_promoted") == []
         and all(r.get(k) is False for k in ("installable", "media_created", "native_route",
                                            "same_live_session", "physical_observation")),
         "not a held 013 report")
    need(r.get("acceptance") == {"groups":31, "historical":17, "matrix_sha256":MATRIX_SHA,
                                "scoped_inherited":["B01", "D05"], "new_full":0},
         "invalid held acceptance scope")
    pinned(root / MATRIX, MATRIX_SHA)
    need(r.get("profile") in PROFILES and set(r["stages"]) == set(plan(r["profile"])),
         "held output omits or adds stages")
    for stage, row in r["stages"].items():
        need(row["private_inventory"] == tree_inventory(root / PRIVATE / stage, output=True),
             "held member inventory differs: " + stage)
    need({p.name for p in (root / PRIVATE).iterdir()} == set(r["stages"]),
         "unsupported extra private stage")
    need({p.name for p in root.iterdir()} == {PRIVATE, MATRIX, REPORT, "DO-NOT-INSTALL.txt"},
         "held top-level output has unexpected members")
    return r


def compare(left, right):
    left, right = plain(left), plain(right)
    need(left != right and all(p.name.endswith(".NON_DRIVABLE") for p in (left,right)),
         "need two independent held outputs")
    a, b = tree_inventory(left,output=True), tree_inventory(right,output=True)
    need(a == b, "replay membership or file fingerprint differs")
    for name in a["files"]:
        with (left / name).open("rb") as f, (right / name).open("rb") as g:
            for expected in iter(lambda:f.read(1024**2),b""):
                need(expected == g.read(1024**2), "replay file differs: " + name)
            need(not g.read(1), "extra replay bytes: " + name)
    r = held_report(left)
    return {"schema":SCHEMA,"comparison_only":True,"identical_files":len(a["files"]),
            "identical_bytes":sum(f["bytes"] for f in a["files"].values()),
            "receipt_sha256":a["files"][REPORT]["sha256"],"profile":r["profile"],
            "stages":sorted(r["stages"]),"gates_promoted":[],"release":NO_GO}


def evidence_scope(data, *, base_key="base_commit", require_status=True):
    need(data.get(base_key) == BASE, "component receipt claims a different revision")
    need(data.get("gates_promoted", []) == [] and data.get("accepted_gates", []) == [],
         "component receipt attempted acceptance promotion")
    statuses = [data[k] for k in ("release", "status") if k in data]
    need((statuses or not require_status) and all(v in {NO_GO,"NO_GO"} for v in statuses),
         "component receipt changed release state")
    for field in ("installable", "live_ce_run", "live_w32a", "live_atlas_frame",
                  "same_live_session", "native_route", "map_or_iso_created", "iso_created",
                  "media_created", "physical_observation", "provider_activated",
                  "permission_bits_written"):
        if field in data:
            need(data[field] is False, "component exceeded held scope: " + field)


def iso_both(raw):
    half = len(raw) // 2
    left = int.from_bytes(raw[:half], "little")
    need(half in (2,4) and left == int.from_bytes(raw[half:], "big"),
         "ambiguous dual-endian ISO extent")
    return left


def witness_mp0(stream):
    """Narrow independent Primary-directory reader, never a guest filesystem service."""
    def window(at, n):
        need(0 <= at and 0 <= n and at+n <= INPUT_FILES["benelux"][0],
             "original member extent outside frozen medium")
        stream.seek(at)
        data = stream.read(n)
        need(len(data)==n, "short original member read")
        return data

    def extent(row):
        need(len(row)>=34 and row[1]==0 and not(row[25]&128)
             and row[26:28]==b"\0\0", "not a single uninterleaved original extent")
        return iso_both(row[2:10]),iso_both(row[10:18]),bool(row[25]&2)

    def find(dir_extent, label, directory):
        lba,size,flag = dir_extent
        need(flag and 0<size<=32768,"unexpected original directory extent")
        data=window(lba*SECTOR,size)
        pos=0
        hits=[]
        while pos<len(data):
            count=data[pos]
            if not count:
                pos=(pos//SECTOR+1)*SECTOR
                continue
            need(34<=count<=len(data)-pos and pos%SECTOR+count<=SECTOR,
                 "original directory record bounds drift")
            row=data[pos:pos+count]
            last=33+row[32]
            need(33<last<=len(row),"original directory identifier bounds drift")
            if row[33:last] in {label,label+b";1"}:
                hit=extent(row)
                need(hit[2] is directory,"original directory/member flag mismatch")
                hits.append(hit)
            pos+=count
        need(len(hits)==1,"original directory/member identity is absent or ambiguous")
        return hits[0]

    pvd=window(16*SECTOR,SECTOR)
    need(pvd[:7]==b"\x01CD001\x01" and iso_both(pvd[128:132])==SECTOR,
         "not the expected Primary volume")
    db=find(extent(pvd[156:190]),b"DB",True)
    return find(db,ORIGINAL_MP0_NAME.encode("ascii"),False)


def bridge_original(original, storage, road, cascade, navigation):
    """Independently bind actually replayed physical bytes, not guest state."""
    iso_pin=INPUT_FILES["benelux"][1]
    need(storage["original_media"]["sha256"] == road["media_sha256"] == cascade["media_sha256"]
         == navigation["original_BeNeLux_iso_sha256"] == iso_pin
         and road["original_mp0_sha256"] == cascade["original_mp0_sha256"] == navigation["original_MP0_sha256"] == ORIGINAL_MP0,
         "road and navigation did not use the same pinned original MP0")
    bindings={}
    with original.open("rb") as stream:
        lba,size,kind=witness_mp0(stream)
        need((lba,size,kind)==(ORIGINAL_MP0_LBA,ORIGINAL_MP0_BYTES,False),
             "independent MP0 original extent differs")
        start=lba*SECTOR
        stream.seek(start)
        h=hashlib.sha256()
        remaining=size
        while remaining:
            block=stream.read(min(1024**2,remaining))
            need(block,"short independent original MP0 body")
            h.update(block)
            remaining-=len(block)
        need(h.hexdigest()==ORIGINAL_MP0,"independent complete original MP0 hash differs")
        expected=[(0,96,96),(2047,23,23),(size-13,29,13)]
        for boot in ("guest_initial_mounted","guest_empty_then_insert"):
            result=storage[boot]
            guestfiles=[f for f in result["files"] if f["name"]==ORIGINAL_MP0_NAME]
            target={"lba":lba,"bytes":size}
            need(len(guestfiles)==1 and guestfiles[0]["primary"]==guestfiles[0]["joliet"]==target
                 and guestfiles[0]["path"]=="/DB/BNLZ.MP0","guest original path/extent differs")
            hits=[r for r in result["windows"] if r["name"]==ORIGINAL_MP0_NAME]
            need([(r["offset"],r["requested"],r["read"]) for r in hits]==expected,
                 "original MP0 seek, cross-sector or final short-read sample missing")
            for row in hits:
                stream.seek(start+row["offset"])
                data=stream.read(row["read"])
                need(row["path"]=="/DB/BNLZ.MP0" and len(data)==row["read"]
                     and sha(data)==row["sha256"],"guest MP0 window differs from original")
            bindings[boot]=hits
    need(bindings["guest_initial_mounted"]==bindings["guest_empty_then_insert"],
         "original samples differ between two scoped guest boots")
    return {"schema":"omega013-original-source-bridge-v1","release":NO_GO,
            "same_source_only_not_same_live_session":True,"actual_bytes_shared_to_live_application":False,
            "original_iso_sha256":iso_pin,"original_mp0_sha256":ORIGINAL_MP0,
            "original_mp0_bytes":size,"primary_lba":lba,
            "source_binding_count":3,"verified_guest_windows":sum(map(len,bindings.values())),
            "windows_by_boot":bindings}


def bound_pair_files(held, preview):
    """Resolve exact materialized compatibility evidence, not an ordinal or body-equality guess."""
    rows = {
        "held": {PAIR_MP0:pinned(held / PAIR_MP0,GRAPH)[0], PAIR_FEA:pinned(held / PAIR_FEA,FEA)[0]},
        "preview-200k": {PAIR_MP0:pinned(preview / PAIR_MP0,GRAPH)[0],
                         COARSE_FEA:pinned(preview / COARSE_FEA,"1ab82d18d586d1b2a2cf87ff992d140a4d7b6d6050371fbdde816a3da8504106",265820)[0]},
    }
    need((held / PAIR_MP0).read_bytes() == (preview / PAIR_MP0).read_bytes(),
         "visible profile is not keyed on the actual held graph")
    return rows


def query_binding(root, binding, mp0_sha256):
    """Read both actual pairs again; do not accidentally make a preview a map role."""
    root = plain(root)
    need(binding in {"held", "preview-200k"} and mp0_sha256 == GRAPH,
         "binding requires the exact strict MP0 identity")
    r = held_report(root)
    need("graphics-binding" in r["stages"], "this replay has no actual graphics handoff")
    held = root / PRIVATE / "h26" / PAIR_DIR
    preview = root / PRIVATE / "graphics-binding"
    rows = bound_pair_files(held, preview)
    b = strict_load(file_record(preview / ROLE_BINDINGS,data=True)[1])
    need(b == binding_record(rows), "persisted graphic binding differs from actual pair")
    return {"schema":"omega013-checked-graphic-binding-v1","binding":binding,
            "graph_sha256":GRAPH,"members":rows[binding],
            "held_navigation_resource_replaced":False,"installable":False,"release":NO_GO}


def binding_record(rows):
    return {"schema":"omega013-detached-graphics-binding-v1","graph_sha256":GRAPH,
            "physical_s5_unchanged":116090,"pairs":rows,"address_key_rebound":False,
            "held_navigation_resource_replaced":False,
            "preview_is_original_or_live_atlas":False,"release":NO_GO}


class Replay(old.Replay):
    def __init__(self,args):
        self.args = args
        self.plan = plan(args.profile)
        names = {"repo_012"} | {x for row in self.plan.values() for x in row["inputs"]}
        missing = [k for k in sorted(names) if getattr(args,k,None) is None]
        need(not missing, "missing immutable inputs: " + ", ".join(missing))
        self.paths = {k:plain(getattr(args,k)) for k in names}
        self.repos = {k[5:]:v for k,v in self.paths.items() if k.startswith("repo_")}
        if "decoded" in self.paths:
            self.paths["rom"] = self.paths["decoded"] / "addressed_image.bin"
            self.paths["rom_map"] = self.paths["decoded"] / "address_map.json"
        if "toolchain_root" in self.paths:
            self.paths["qemu"] = self.paths["toolchain_root"] / "usr/bin/qemu-system-sh4"
        self.frozen = {k:check_revision(v,k) for k,v in sorted(self.repos.items())}
        base = self.repos["012"] / TREE
        self.matrix = pinned(base / "omega_absolute_008/release-engineering/ACCEPTANCE-008.json", MATRIX_SHA,data=True)[1]
        m = strict_load(self.matrix)
        need(len(m["gates"]) == 31 and len(m["historical_crosswalk"]) == 17
             and m["passed_scoped"] == ["B01", "D05"] and m["full_release_gates_confirmed"] == 0,
             "immutable 31/17 evidence scope changed")
        self.lock = strict_load(file_record(LOCK,data=True)[1])
        need(set(self.lock) == {"schema","base","lanes"}
             and self.lock["schema"] == LOCK_SCHEMA and self.lock["base"] == BASE
             and set(self.lock["lanes"]) <= ENTRY.keys(), "invalid OMEGA 013 fixed entrypoint lock")
        self.inputs = self.snapshot_inputs()
        self.code = self.snapshot_code()
        self.control_files = self.snapshot_controls()

    def snapshot_controls(self):
        out = {}
        for key,path in (("wrapper",__file__),("locks",LOCK),("frozen_012_helper",OLD_HELPER)):
            out[key] = file_record(path)[0]
        prior = self.repos["012"] / TREE / "omega_absolute_012/integration"
        for k,h in PHYSICAL_PINS.items():
            out[k] = pinned(prior / k,h)[0]
        return out

    def snapshot_inputs(self):
        out = {k:pinned(self.paths[k],finger,size)[0]
               for k,(size,finger) in INPUT_FILES.items() if k in self.paths}
        if "modules" in self.paths:
            inv = tree_inventory(self.paths["modules"])
            need(len(inv["directories"]) == 154 and len(inv["files"]) == 674
                 and sha(obj_bytes(inv["files"])) == old.frozen.MODULES,
                 "decoded component sections drifted")
            out["modules"] = {"directories":154,"files":674,"manifest_sha256":old.frozen.MODULES}
        return out

    def snapshot_code(self):
        out = {}
        for lane in sorted(set(self.plan) & ENTRY.keys()):
            row = self.lock["lanes"].get(lane)
            tool = ENTRY[lane]
            rels = EXTRA.get(lane,{})
            need(type(row) is dict and set(row) == {"code","stdout"}
                 and type(row["code"]) is dict and {tool,*rels.values()} <= row["code"].keys()
                 and set(row["stdout"]) == {"proof",*rels}
                 and all(is_hash(v) for v in row["stdout"].values()),
                 "missing or invalid exact lane lock: " + lane)
            for name,digest in row["code"].items():
                need(safe_key(name) and name.startswith(tool.split("/",1)[0] + "/")
                     and is_hash(digest), "invalid component dependency path")
                need(name not in out,"duplicate code path across peer lanes")
                out[name] = pinned(CAMPAIGN / name,digest)[0]
        return out

    def peer(self,lane,args,work,kind="proof"):
        row = self.lock["lanes"][lane]
        rel = ENTRY[lane] if kind=="proof" else EXTRA[lane][kind]
        current = CAMPAIGN / rel
        pinned(current,row["code"][rel])
        result, stdout = self.child(current,args,work,row["stdout"][kind],timeout=1200)
        write_new(work / ("exact-stdout.receipt.json" if kind=="proof" else kind+".receipt.json"),stdout)
        return result

    def run_sh4(self,work,h26):
        args=("--toolchain-root",self.paths["toolchain_root"],
              "--comparison-root",self.paths["comparison_root"])
        plain_fp=self.peer("sh4",args,work)
        banks=self.peer("sh4",args,work,"banks")
        levels={}
        for r,sch,n,boots in ((plain_fp,"omega013-sh4-fpu-conformance-v1",190,8),
                              (banks,"omega013-sh4-fpu-banks-v1",30,4)):
            evidence_scope(r)
            need(r["schema"] == sch and r["evidence_level"] == "architecture-only"
                 and r["reference_words_per_run"] == n and r["fresh_emulator_runs"] == boots
                 and r["boot_or_oem_credit"] is False and r["system_exceptions_tested"] is False
                 and r["all_documented_words_matched"] is True and r["all_negative_controls_detected"] is True,
                 "standalone architecture proof no longer matches its audited scope")
            levels[sch]={"reference_words_per_run":n,"fresh_emulator_runs":boots}
        return {"ordinary_author_written_guest_only":True,"live_ce":False,"probes":levels}

    def run_storage(self,work,h26):
        p = self.paths
        t = p["toolchain_root"]
        r = self.peer("storage",("--repo",self.repos["012"],"--original",p["benelux"],
                                 "--decoded",p["decoded"],"--modules",p["modules"],
                                 "--toolchain-root",t,"--sh4cc-root",p["sh4cc_root"]),work)
        evidence_scope(r,base_key="prior_commit")
        need(r["schema"] == "omega013-guest-optical-component-v1"
             and r["new_acceptance_criteria"]==[] and r["original_untouched"] is True
             and r["same_session_insert_without_cpu_state_injection"] is True
             and all(r[k] is False for k in ("oem_cdfs_mounted","live_windows_ce","live_w32a_descriptor","live_atlas"))
             and all(len(r[boot]["windows"])==10 and len(r[boot]["files"])==4
                     for boot in ("guest_initial_mounted","guest_empty_then_insert"))
             and r["original_media"]=={"bytes":INPUT_FILES["benelux"][0],"sha256":INPUT_FILES["benelux"][1]},
             "not a read-only authored guest and original FEA handoff")
        return {"native_windows_ce_file_service":False,"live_data_manager_or_atlas":False,
                "guest_boots":2,"verified_windows_each":10}

    def run_road(self,work,h26):
        p = self.paths
        r = self.peer("road",("--repo",self.repos["012"],"--modules",p["modules"],
                             "--original",p["benelux"],"--held-mp0",h26/PAIR_DIR/PAIR_MP0,
                             "--private-output",work/"delta.NON_DRIVABLE"),work)
        c = self.peer("road",("--repo",self.repos["012"],"--modules",p["modules"],
                             "--original",p["benelux"]),work,"cascade")
        evidence_scope(r,base_key="base")
        evidence_scope(c,base_key="base")
        need(r["schema"]=="omega-absolute-013/road/exclusion-delta/1"
             and r["level"]=="detached_stock_numerical_local_intervention"
             and r["strict_H26_mp0_before_and_after_sha256"]==GRAPH
             and all(r[f] is False for f in ("road_permissions_established","live_route_evidence",
                                           "media_emitted","strict_H26_loaded_into_stock"))
             and c["schema"]=="omega-absolute-013/road/cascade/1" and c["stock_numerical_paths"]==8
             and all(c[f] is False for f in ("whole_route_or_policy_executed","H26_loaded_into_stock","media_emitted")),
             "local route exclusion witness exceeded the audited evidence")
        need(file_record(work/"delta.NON_DRIVABLE/LOCAL-EXCLUSION-013.json")[0]==
             file_record(work/"exact-stdout.receipt.json")[0],"road receipt-only output differs")
        pinned(h26/PAIR_DIR/PAIR_MP0,GRAPH)
        return {"strict_graph_retained":GRAPH,"native_permissions_admitted_for_h26":False,"stock_cascade_paths":8}

    def run_resources(self,work,h26):
        r = self.peer("resources",("--repo",self.repos["012"],"--modules",self.paths["modules"],
                                  "--held",h26/CAPSULE_DIR,"--private-output",work/"author.NON_DRIVABLE.s8"),work)
        evidence_scope(r,base_key="base",require_status=False)
        held = r["held_h26"]
        need(r["schema"]=="omega013-author-s8-v1" and r["synthetic_authored"] is True
             and r["s8_rows"]==5 and r["production_resources_emitted"]==0 and r["accepted_gates"]==[]
             and all(r[f] is False for f in ("system_open","live_address_search","route","iso"))
             and held["physical"]=={"S5":116090,"S7":44204,"S8":0,"S9":0}
             and held["mp0_sha256"]==GRAPH and held["new_S8_S9_rows_emitted"]==0,
             "authored S8 is not the audited separate synthetic fixture")
        root=work/"author.NON_DRIVABLE.s8"
        pinned(root/"BASELINE.raw",r["baseline_decoded_sha256"])
        pinned(root/"AUTHORED.raw",r["authored_decoded_sha256"])
        need(file_record(root/"RECEIPT.json")[0]==file_record(work/"exact-stdout.receipt.json")[0],
             "materialized synthetic S8 receipt differs")
        pinned(h26/CAPSULE_DIR/old.H26,old.HELD_H26)
        return {"strict_graph_retained":GRAPH,"catalog_native_roles_added_to_h26":0,
                "synthetic_native_s8_rows":5}

    def run_navigation(self,work,h26):
        r = self.peer("navigation",("--repo",self.repos["012"],"--modules",self.paths["modules"],
                                   "--original",self.paths["benelux"]),work)
        evidence_scope(r)
        need(r["schema"] == "omega013-native-indexed-frontier-v1"
             and all(r[f] is False for f in ("native_real_allocator_or_system_context",
                 "native_policy_or_live_provider_executed","native_path_reconstruction_or_maneuvers",
                 "route_calculation_or_SetDestination")),
             "not the reviewed scoped original navigation result")
        return {"phase":"typed stock local index/frontier","full_route":False,"author_graph_used":False}

    def original_binding(self,work,all_work):
        def completed(lane,name="exact-stdout.receipt.json"):
            fp=self.lock["lanes"][lane]["stdout"]["cascade" if name=="cascade.receipt.json" else "proof"]
            return strict_load(pinned(all_work/lane/name,fp,data=True)[1])
        result=bridge_original(self.paths["benelux"],completed("storage"),completed("road"),
                               completed("road","cascade.receipt.json"),completed("navigation"))
        write_new(work/"ORIGINAL-SOURCE-BRIDGE-013.json",obj_bytes(result))
        return result

    def coarse_baseline(self,work,h26):
        base = self.repos["012"] / TREE / "omega_absolute_012"
        p = self.paths
        row = strict_load(pinned(base / "integration/LANE-PINS-012.json",
                                 "b86aeba3e67062b10d7fe45c38acc18714ab55966c3f20cdfa62739a3fca604f",data=True)[1])["lanes"]["atlas"]
        rel = "atlas/coarse_fea_012.py"
        tool = base / rel
        pinned(tool,row["code"][rel])
        dest = work / COARSE
        r, stdout = self.child(tool,("--repo",self.repos["011"],"--held",h26/PAIR_DIR,
                                     "--h26-zip",p["h26_zip"],"--mf002-zip",p["mf002_zip"],
                                     "--decoded",p["decoded"],"--modules",p["modules"],
                                     "--original",p["benelux"],"--output",dest),work,row["stdout"]["proof"])
        need(r["base"] == REVS["011"] and r["native_header_enabled"] is False
             and r["gates_promoted"] == [] and (dest/COARSE_PROOF).read_bytes() == stdout,
             "the inherited separate FEA artifact/proof was not actually rebuilt")
        return {"replayed_inherited_not_new_result":True,"artifact":r["artifacts"][COARSE_FEA],
                "component_sha256":sha(stdout)}

    def graphics_binding(self,work,all_work):
        h = all_work/"h26"/PAIR_DIR
        c = all_work/"coarse-baseline"/COARSE
        proof = strict_load(file_record(c/COARSE_PROOF,data=True)[1])
        inherited = old.detached_display(proof,c,h,work)
        rows = bound_pair_files(h,work)
        bound = binding_record(rows)
        write_new(work/ROLE_BINDINGS,obj_bytes(bound))
        return {"bound_graph_sha256":GRAPH,"actual_pairs":rows,"separate_preview_handoff":inherited,
                "h26_roles_unchanged":True}

    def run_stage(self,stage,work):
        dest = work/stage
        dest.mkdir(mode=0o700)
        if stage == "h26":
            result = self.h26(dest)
        elif stage == "revision-control":
            result = self.revision_control(dest,work/"h26")
        elif stage == "coarse-baseline":
            result = self.coarse_baseline(dest,work/"h26")
        elif stage == "graphics-binding":
            result = self.graphics_binding(dest,work)
        elif stage == "original-binding":
            result = self.original_binding(dest,work)
        else:
            result = getattr(self, "run_" + stage)(dest,work/"h26")
            result = {"component_receipt_sha256":self.lock["lanes"][stage]["stdout"]["proof"],
                      "additional_receipt_sha256":{k:v for k,v in self.lock["lanes"][stage]["stdout"].items()
                                                    if k!="proof"},**result}
        return {"observed":result,"after":self.plan[stage]["after"],"scope":self.plan[stage]["scope"],
                "private_inventory":tree_inventory(dest,output=True)}

    def execute(self,target):
        target.mkdir(mode=0o700)
        work = target/PRIVATE
        work.mkdir(mode=0o700)
        seen, pending = {}, {}
        with ThreadPoolExecutor(max_workers=self.args.jobs) as pool:
            while set(seen) != set(self.plan):
                ready = sorted(k for k,v in self.plan.items() if k not in seen and k not in pending.values()
                               and set(v["after"]) <= seen.keys())
                for name in ready[:self.args.jobs-len(pending)]:
                    pending[pool.submit(self.run_stage,name,work)] = name
                need(pending,"empty or cyclic executable dependency plan")
                finished,_ = wait(pending,return_when=FIRST_COMPLETED)
                for task in sorted(finished,key=pending.__getitem__):
                    seen[pending.pop(task)] = task.result()
        for job,row in seen.items():
            need(row["private_inventory"] == tree_inventory(work/job,output=True),
                 "one component touched another held artifact: " + job)
        need(self.snapshot_controls() == self.control_files and self.snapshot_code() == self.code
             and self.snapshot_inputs() == self.inputs,"absolute input or component bytes drifted")
        need(self.frozen == {k:check_revision(v,k) for k,v in self.repos.items()},
             "a frozen revision changed")
        write_new(target/MATRIX,self.matrix)
        write_new(target/"DO-NOT-INSTALL.txt",
                  b"BLOCKER 001 / NO_GO\nPrivate read-only original probes and held fixtures. No disc or deployment.\n")
        r = {"schema":SCHEMA,"base_commit":BASE,"profile":self.args.profile,"release":NO_GO,
             "review_inputs":self.control_files,"reviewed_component_code":self.code,
             "baselines":{k:{"git":REVS[k],"manifest_sha256":MANIFESTS[k],"files":n}
                          for k,n in self.frozen.items()},"input_files":self.inputs,
             "stages":seen,"acceptance":{"groups":31,"historical":17,"matrix_sha256":MATRIX_SHA,
                                         "scoped_inherited":["B01","D05"],"new_full":0},
             "gates_promoted":[],"same_live_session":False,"native_route":False,
             "media_created":False,"physical_observation":False,"installable":False}
        write_new(target/REPORT,obj_bytes(r))
        held_report(target)
        return r


def main(argv=None):
    p = ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("plan","run","verify","compare","query-binding","release-guard"))
    p.add_argument("--profile",choices=tuple(PROFILES),default="campaign")
    p.add_argument("--jobs",type=int,choices=(1,2),default=1)
    p.add_argument("--output",type=Path)
    p.add_argument("--other",type=Path)
    p.add_argument("--binding",choices=("held","preview-200k"))
    p.add_argument("--mp0-sha256")
    for option in ("repo-008","repo-009","repo-011","repo-012","h26-zip","mf002-zip",
                   "benelux","decoded","modules","toolchain-root","comparison-root","sh4cc-root"):
        p.add_argument("--"+option,type=Path)
    a = p.parse_args(argv)
    try:
        if a.action == "release-guard":
            sys.stdout.buffer.write(obj_bytes({"release":NO_GO,"installable":False,"media_created":False}))
            return 3
        if a.action == "plan":
            r = {"schema":SCHEMA,"profile":a.profile,"stages":plan(a.profile),
                 "required_common_input":"repo_012","release":NO_GO}
        else:
            need(a.output is not None,"missing output/held tree path")
            out = plain(a.output)
            if a.action == "compare":
                need(a.other is not None,"need second independent held output")
                r = compare(out,a.other)
            elif a.action == "query-binding":
                r = query_binding(out,a.binding,a.mp0_sha256)
            else:
                need(out.name.endswith(".NON_DRIVABLE") and out.parent.is_dir(),
                     "expected a private held .NON_DRIVABLE output path")
                if a.action == "run": need(not os.path.lexists(out),"no replacing an existing output")
                else: need(out.is_dir(),"no held output for fresh verification")
                runner = Replay(a)
                with tempfile.TemporaryDirectory(prefix=".omega013-",dir=out.parent) as tmp:
                    draft = Path(tmp)/"staged.NON_DRIVABLE"
                    r = runner.execute(draft)
                    if a.action == "run":
                        publish(draft,out)
                    else:
                        r = compare(out,draft)
                        r["fresh_rebuild_performed"] = True
        sys.stdout.buffer.write(obj_bytes(r))
        return 0
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as error:
        print("OMEGA 013 HOLD: " + str(error),file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
