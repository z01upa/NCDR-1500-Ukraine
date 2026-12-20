#!/usr/bin/env python3
"""Functional held OMEGA 015 handoffs, not an Atlas/Windows CE installation or an ISO factory."""
from argparse import ArgumentParser
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import os
import subprocess
import sys
import tempfile

from source_handoff_015 import bind, ISO_SHA, MP0
from author_handoff_015 import CORNERS, GRAPH_PARCELS, corner_members, seam_members

HERE = Path(__file__).resolve().parent
CAMPAIGN = HERE.parent
TREE = Path("research/omega-native-open-blocker-001")
BASE = "7ca5eeff19c899cbe3550819282d80dbee7473d6"
MANIFEST = "ddbdaa6abbf04d01a231653c5e6a4d9f78bca3f37f40004a19247ff5def7a655"
LOCK = HERE / "LANE-PINS-015.json"
LOCK_SCHEMA = "omega015-fixed-entrypoints-v1"
SCHEMA = "omega015-held-source-and-typed-handoffs-v1"
REPORT = "FULL-CHAIN-015.json"
PRIVATE = "private.NON_DRIVABLE"
ORIGINAL = "ORIGINAL-CONSUMER-BINDING-015.json"
AUTHORED = "AUTHOR-GRAPH-BOUNDARIES-015.json"
DIAG = "STATUS-015.json"
WARNING = "DO-NOT-INSTALL.txt"

# The old wrapper is executable reviewed project code, not a manifest-supplied command.
OLD = CAMPAIGN.parent / "omega_absolute_014" / "integration"
OLD_PINS = {
    "map_factory_014.py": "85f18a5362e5fbd5357cc639240066e04e79380d74af3f42f68aad93279a4ffe",
    "physical_handoff_014.py": "5a8f38dd657b43a039b742fd7fe40c2b49d75915efc1e10f6b37332f0e730754",
}
import hashlib
import struct
import zlib
for f, expected in OLD_PINS.items():
    if hashlib.sha256((OLD / f).read_bytes()).hexdigest() != expected:
        raise SystemExit("OMEGA 015 HOLD: frozen 014 integration changed")
sys.path.insert(0, str(OLD))
try:
    spec = spec_from_file_location("_omega014_frozen", OLD / "map_factory_014.py")
    old = module_from_spec(spec)
    spec.loader.exec_module(old)
finally:
    sys.path.pop(0)
symbols = ("need", "sha", "obj_bytes", "strict_load", "is_hash", "plain", "safe_key",
           "file_record", "pinned", "tree_inventory", "git", "publish", "write_new",
           "NO_GO", "MATRIX", "MATRIX_SHA", "GRAPH", "CAPSULE_DIR", "PAIR_DIR", "PAIR_MP0")
globals().update({k: getattr(old, k) for k in symbols})
HISTORICAL = {**old.HISTORICAL, "014": BASE}
HISTORICAL_MANIFESTS = {**old.HISTORICAL_MANIFESTS, "014": MANIFEST}

ENTRY = {
    "navigation": "navigation/native_route_finalize_015.py",
    "system": "system/linux_r2d_file_015.py",
    "road": "road/author_seam_015.py",
    "resources": "resources/corners_resource_015.py",
    "atlas": "atlas/atlas_l15.py",
}
NODE = {
    "h26": ((), ("repo_008", "repo_009", "h26_zip", "mf002_zip"), "exact inherited strict H26 and baseline display pair"),
    "revision": (("h26",), ("repo_009", "mf002_zip"), "real mixed same-body MP0 refused by prior consumer"),
    "navigation": ((), ("modules", "benelux"), "unchanged offline Siemens route calculation component only"),
    "system": ((), ("toolchain_root", "comparison_root", "sh4cc_root", "kernel"), "independent author-file lifecycle experiment only; never Windows CE"),
    "road": ((), ("modules",), "two authored non-drivable seam parcels; explicit typed continuation, not road access"),
    "resources": ((), ("modules", "benelux"), "separate authored non-drivable corner packaging; original header corroboration only"),
    "atlas": ((), ("modules", "benelux"), "original FEA detached projection/label component only"),
    "original": (("navigation", "atlas"), ("benelux",), "independently parse exact disc namespaces and full MP0/FEA identities"),
    "author": (("road", "resources", "revision"), (), "consume actual authored output while refusing mixed graph domains"),
    "diagnosis": (("system", "author", "original"), (), "blocked release report keyed to completed component evidence"),
}
PROFILES = {
    "campaign": ("diagnosis",),
    "held": ("revision",),
    "original": ("original",),
    "author": ("author",),
    **{k: (k,) for k in ENTRY},
}
COMMON = ("repo_014",)
ROAD_DIR = "road-seam.NON_DRIVABLE"
CORNER_DIR = "corners.NON_DRIVABLE.corners"
FLAGS = {"installable": False, "media_created": False, "live_windows_ce": False,
         "live_w32a": False, "live_route": False, "live_atlas": False, "physical_observation": False}

def plan(name):
    done, todo = {}, set(PROFILES[name])
    while todo:
        k = min(todo)
        todo.remove(k)
        if k in done:
            continue
        after, inputs, scope = NODE[k]
        done[k] = {"after": list(after), "inputs": list(inputs), "scope": scope}
        todo.update(k2 for k2 in after if k2 not in done)
    return dict(sorted(done.items()))


def check_revision(repo, rev):
    if rev != "014":
        return old.check_revision(repo, rev)
    need(git(repo, "rev-parse", "HEAD").strip() == BASE, "wrong exact OMEGA 014 parent commit")
    delta = git(repo, "status", "--porcelain=v1", "--untracked-files=all", "--",
                "src", "research", "AGENTS.md", "README.md",
                ":(exclude)research/omega-native-open-blocker-001/omega_absolute_015")
    need(not delta, "historical working bytes differ")
    d = repo / TREE / "omega_absolute_014"
    rows = strict_load(pinned(d / "SHA256-MANIFEST.json", MANIFEST, data=True)[1])["files"]
    need(type(rows) is dict and len(rows) == 106, "incomplete OMEGA 014 manifest")
    for name, data in sorted(rows.items()):
        need(safe_key(name) and file_record(d / name)[0] == data, "historical member drift: " + name)
    return len(rows)


def require_scope(r):
    old.require_no_go(r)
    need(type(r) is dict, "component stdout is not an object")
    for k in ("new_full_release_criteria", "new_gates_promoted", "gates_promoted", "accepted_gates", "new_acceptance_criteria"):
        if k in r:
            need(r[k] == [], "detached result cannot promote gate: " + k)
    for k in FLAGS | {"route_calculation_live": False, "physical": False, "live_provider": False,
                      "live_filesys": False, "live_data_manager": False, "author_h26_modified": False,
                      "iso_created": False, "iso_written": False, "usable_for_navigation": False}:
        if k in r:
            need(r[k] is False, "detached result exceeded acceptance scope: " + k)


def role_status(stages):
    return old.role_status(stages)


def held_report(root):
    root = plain(root)
    need(root.name.endswith(".NON_DRIVABLE"), "not a held 015 directory")
    r = strict_load(file_record(root / REPORT, data=True)[1])
    need(r["schema"] == SCHEMA and r["base_commit"] == BASE and r["release"] == NO_GO
         and r["acceptance"] == old.ARCH_SCOPE and r["gates_promoted"] == []
         and all(r[k] is v for k, v in FLAGS.items()), "not held 015 evidence")
    pinned(root / MATRIX, MATRIX_SHA)
    need(r["profile"] in PROFILES and set(r["stages"]) == set(plan(r["profile"])), "invalid reconstructed stage set")
    need(r["role_status"] == role_status(r["stages"]), "role state differs from actual rebuild")
    for lane, item in r["stages"].items():
        stage = plan(r["profile"])[lane]
        need(item["after"] == stage["after"] and item["scope"] == stage["scope"]
             and tree_inventory(root / PRIVATE / lane, output=True) == item["private_inventory"],
             "actual held stage inventory changed: " + lane)
    need({p.name for p in root.iterdir()} == {REPORT, MATRIX, PRIVATE, WARNING}
         and {p.name for p in (root / PRIVATE).iterdir()} == set(r["stages"]), "unexpected held members")
    return r


def compare(a, b):
    a, b = plain(a), plain(b)
    need(a != b and held_report(a) == held_report(b), "two independent equal held receipts required")
    xa, xb = tree_inventory(a, output=True), tree_inventory(b, output=True)
    need(xa == xb, "held directory membership differs")
    for n in xa["files"]:
        with (a / n).open("rb") as l, (b / n).open("rb") as r:
            for block in iter(lambda: l.read(1 << 20), b""):
                need(block == r.read(len(block)), "held bytes differ: " + n)
            need(not r.read(1), "right held member is longer")
    return {"schema": SCHEMA, "release": NO_GO, "same_actual_bytes": True,
            "identical_files": len(xa["files"]), "identical_bytes": sum(v["bytes"] for v in xa["files"].values()),
            "receipt_sha256": xa["files"][REPORT]["sha256"], "gates_promoted": [],
            "stages": sorted(held_report(a)["stages"])}


def diagnosis(stage_names):
    actual = set(stage_names)
    reasons = {
        "A01": ["no_repeatable_live_Windows_CE_FILESYSTEM", "no_stock_W32A_registration_or_full_ROM_file_read"],
        "B02": ["no_live_Data_Manager_Atlas_surface_or_CID_frame"],
        "C01": ["no_live_SetDestination_or_complete_RouteCalculation_with_published_maneuvers"],
        "D01": ["no_full_routable_author_MP0_or_approved_real_address_access_lineage"],
        "E01": ["no_documented_physical_acceptance;_no_installable_ISO"],
    }
    # This is an evidence-scoped workflow status, not a score or a new acceptance validator.
    bounded = [k for k in ("atlas", "navigation", "resources", "road", "system") if k in actual]
    return {"release": NO_GO, "gates_promoted": [], "inherited_limited": old.ARCH_SCOPE["scoped_inherited"],
            "bounded_components_replayed": bounded, "unresolved_frontier": reasons, **FLAGS}


def read_members(path, want):
    need(path.is_dir() and {p.name for p in path.iterdir()} == set(want), "unexpected actual authored members")
    return {k: file_record(path / k, 2**20, data=True)[1] for k in sorted(want)}


def road_readback(path, r):
    a, b = "A.NON_DRIVABLE.page", "B.NON_DRIVABLE.page"
    w = read_members(path, (a,b,"binding.json"))
    d = strict_load(w["binding.json"])
    need(d == r["binding"] and sha(w["binding.json"]) == r["binding_sha256"]
         and d["graph_sha256"] == r["synthetic_source_sha256"] and d["release"] == NO_GO
         and r["compiled_only_decoded_parcels"] is True and r["traffic_permission_proven"] is False
         and r["H26_or_original_used"] is False and r["native_route_proven"] is False,
         "road mode or materialized binding differs")
    return seam_members(w[a],w[b],d)


def corner_readback(path, r, raw):
    names = (*CORNERS.values(), *(f"PARCEL-{p}.NON_DRIVABLE.page" for p in GRAPH_PARCELS))
    members = read_members(path, (*names,"RECEIPT.json"))
    need(members.pop("RECEIPT.json") == raw and r["files"] ==
         {k:{"bytes":len(v),"sha256":sha(v)} for k,v in members.items()}
         and r["original_readonly_control"]["original_sha256"] == ISO_SHA
         and r["original_readonly_control"]["prefix_copied_to_author"] is False
         and all(r[k] is False for k in ("modified_H26", "file_open_executed", "installed_resource",
                                      "original_prefix_reused", "original_edition_identity_proven"))
         and r["novel_real_H26_outputs"] == 0,
         "corner physical bytes or explicitly non-OEM scope differ")
    return {**corner_members(members,r),"disabled_label_edition_sha256":r["common_not_oem_sha256"]}


def author_handoff(work, road, corners):
    r = road_readback(work / "road" / ROAD_DIR, road)
    byte_proof = file_record(work / "resources" / "exact-stdout.receipt.json", data=True)[1]
    c = corner_readback(work / "resources" / CORNER_DIR, corners, byte_proof)
    graph_set = {r["fictional_graph_sha256"],c["fictional_graph_sha256"],GRAPH,MP0[2]}
    pages = set(r["page_sha256"].values()) | set(c["page_sha256"].values())
    need(len(graph_set) == 4 and len(pages) == 4 and not graph_set.intersection(pages),
         "non-mergeable graph spaces unexpectedly alias")
    pinned(work / "h26" / PAIR_DIR / PAIR_MP0, GRAPH)
    return {"road_seam":r,"corner_resource":c,"strict_h26_sha256":GRAPH,
            "original_mp0_sha256":MP0[2],"eight_held_roles_untouched":True,
            "cross_graph_substitution_allowed":False,"author_route_or_access_proven":False}


def query(out, binding, source, target, owner, side, tag):
    report = held_report(out)
    need(binding in ("road-seam","corner-owner") and "author" in report["stages"] and type(owner) is int,
         "need actual authored output and authorized typed query")
    w = out / PRIVATE
    receipt = lambda k: strict_load(file_record(w / k / "exact-stdout.receipt.json", data=True)[1])
    current = author_handoff(w, receipt("road"), receipt("resources"))
    need(strict_load(file_record(w / "author" / AUTHORED, data=True)[1]) == current,
         "persisted author handoff does not reproduce")
    if binding == "corner-owner":
        c = current["corner_resource"]
        need(source == c["fictional_graph_sha256"] and target == c["disabled_label_edition_sha256"]
             and side is None and tag is None and str(owner) in c["explicit_owner_lists"],
             "exact corner graph and label revision required; no cross-edition or implied direction")
        return {"binding":binding,"source_graph_sha256":source,"label_edition_sha256":target,
                "owner":owner,"directed_rows":c["explicit_owner_lists"][str(owner)], "release":NO_GO}
    d = current["road_seam"]
    page = d["page_sha256"]
    need({source,target} == set(page.values()) and source != target and type(side) is type(tag) is int
         and side in (0,1), "two exact seam page identities, local side and signed foreign tag required")
    slot = "A" if page["A"] == source else "B"
    other = "B" if slot == "A" else "A"
    actual = [r for r in d["seam_pairs"] if (r[slot]["edge"],r[slot]["local_side"],
               r["ordered_endpoints"][1-side][2]) == (owner,side,tag)]
    need(len(actual) == 1, "wrong ordinal, side or signed far tag for exact seam")
    return {"binding":binding,"source_page_sha256":source,"target_page_sha256":target,
            "source":actual[0][slot],"target":actual[0][other],"signed_foreign_tag":tag,
            "live_provider_resolved":False,"road_permission_proven":False,"release":NO_GO}


class Replay(old.Replay):
    def __init__(self, a):
        self.args = a
        self.plan = plan(a.profile)
        names = set(COMMON) | {k for v in self.plan.values() for k in v["inputs"]}
        missing = sorted(k for k in names if getattr(a, k) is None)
        need(not missing, "missing prescribed input(s): " + ", ".join(missing))
        self.paths = {k: plain(getattr(a, k)) for k in sorted(names)}
        self.repos = {k[5:]: v for k, v in self.paths.items() if k.startswith("repo_")}
        self.frozen = {k: check_revision(p, k) for k, p in self.repos.items()}
        self.matrix = pinned(self.repos["014"] / TREE / "omega_absolute_008/release-engineering/ACCEPTANCE-008.json",
                             MATRIX_SHA, data=True)[1]
        m = strict_load(self.matrix)
        need(len(m["gates"]) == 31 and len(m["historical_crosswalk"]) == 17
             and m["passed_scoped"] == ["B01", "D05"] and m["full_release_gates_confirmed"] == 0,
             "31/17 matrix scope changed")
        self.lock = strict_load(file_record(LOCK, data=True)[1])
        need(set(self.lock) == {"schema", "base", "lanes"} and self.lock["schema"] == LOCK_SCHEMA
             and self.lock["base"] == BASE and self.lock["lanes"].keys() <= ENTRY.keys(), "invalid 015 lane lock")
        self.inputs, self.code, self.controls = self.snapshot_inputs(), self.snapshot_code(), self.snapshot_controls()

    def snapshot_inputs(self):
        result = old.prior.Replay.snapshot_inputs(self)
        if "kernel" in self.paths:
            result["kernel"] = file_record(self.paths["kernel"], 16 * 1024**2)[0]
            need(result["kernel"]["sha256"] == "29d9b2aba604a0f53a5dc3b5d0f2b8e35d497de1129f8ee5139eb6fdf0db692f",
                 "not the verified independent open-source Linux kernel")
        return result

    def snapshot_controls(self):
        result = {f: pinned(OLD / f, h)[0] for f,h in OLD_PINS.items()}
        result.update({f: file_record(HERE / f)[0] for f in ("map_factory_015.py", "source_handoff_015.py", "author_handoff_015.py", LOCK.name)})
        return result

    def snapshot_code(self):
        result = {}
        for k in sorted(set(self.plan) & ENTRY.keys()):
            need(k in self.lock["lanes"], "source/receipt not locked: " + k)
            doc = self.lock["lanes"][k]
            need(set(doc) == {"code", "stdout_sha256"} and is_hash(doc["stdout_sha256"])
                 and type(doc["code"]) is dict and ENTRY[k] in doc["code"], "wrong reviewed lane entry: " + k)
            d = ENTRY[k].split("/")[0] + "/"
            for name, sha256 in sorted(doc["code"].items()):
                need(safe_key(name) and name.startswith(d) and is_hash(sha256)
                     and name not in result, "unexpected lane code member")
                result[name] = pinned(CAMPAIGN / name, sha256)[0]
        return result

    def actual(self, k, args, work):
        doc = self.lock["lanes"][k]
        tool = CAMPAIGN / ENTRY[k]
        pinned(tool, doc["code"][ENTRY[k]])
        r, raw = self.child(tool, args, work, doc["stdout_sha256"], timeout=900)
        require_scope(r)
        write_new(work / "exact-stdout.receipt.json", raw)
        return r, raw

    def receipt(self, k, work):
        r = strict_load(pinned(work / k / "exact-stdout.receipt.json",
                               self.lock["lanes"][k]["stdout_sha256"], data=True)[1])
        require_scope(r)
        return r

    def component_args(self, has_disc=False):
        p = self.paths
        return ("--repo", self.repos["014"], "--modules", p["modules"],
                *(("--original", p["benelux"]) if has_disc else ()))

    def run_navigation(self, w):
        r, raw = self.actual("navigation", self.component_args(True), w)
        need(r["original"]["iso_sha256"] == ISO_SHA and r["original"]["mp0_sha256"] == MP0[2]
             and r["release"] == NO_GO and r["route_calculation_live"] is False,
             "navigation did not use the exact original; not a held result")
        return {"receipt_sha256": sha(raw), "live_route": False, "bounded": True}

    def run_atlas(self, w):
        r, raw = self.actual("atlas", self.component_args(True), w)
        need(r["original_iso_sha256"] == ISO_SHA and is_hash(r["source_fea_sha256"])
             and r["live_atlas"] is False, "Atlas component source or scope drift")
        return {"receipt_sha256": sha(raw), "live_atlas": False, "bounded": True}

    def run_system(self, w):
        p = self.paths
        args = ("--repo", self.repos["014"], "--toolchain-root", p["toolchain_root"],
                "--comparison-root", p["comparison_root"], "--sh4cc-root", p["sh4cc_root"],
                "--kernel", p["kernel"])
        r, raw = self.actual("system", args, w)
        need(r["schema"] == "omega015-linux-r2d-regular-file-lifecycle-v1"
             and r["actual_linux_guest"] is True and r["all_linux_reads_exact"] is True
             and r["fresh_emulator_runs"] == 4 and r["native_rom_bytes"] == 0
             and r["live_ce_run"] is False, "system comparison exceeded open source filesystem scope")
        return {"receipt_sha256": sha(raw), "live_windows_ce": False, "live_w32a": False,
                "independent_open_source_guest": True}

    def run_road(self, w):
        r, raw = self.actual("road", (*self.component_args(), "--private-output", w / ROAD_DIR), w)
        need(r["schema"] == "omega015-author-seam-receipt-v1", "not exact authored seam component")
        result = road_readback(w / ROAD_DIR, r)
        return {"receipt_sha256": sha(raw), "exact_authored_seam": result}

    def run_resources(self, w):
        r, raw = self.actual("resources", (*self.component_args(True), "--out", w / CORNER_DIR), w)
        need(r["schema"] == "omega015-fictional-corners-physical-v1", "not authored physical corner component")
        result = corner_readback(w / CORNER_DIR, r, raw)
        return {"receipt_sha256": sha(raw), "exact_authored_explicit_corners": result}

    def run_stage(self, k, work):
        w = work / k
        w.mkdir(mode=0o700)
        h26 = work / "h26"
        if k == "h26":
            r = self.h26(w)
        elif k == "revision":
            r = self.revision_control(w, h26)
        elif k == "original":
            r = bind(self.paths["benelux"], self.receipt("navigation", work), self.receipt("atlas", work))
            write_new(w / ORIGINAL, obj_bytes(r))
        elif k == "author":
            r = author_handoff(work, self.receipt("road", work), self.receipt("resources", work))
            write_new(w / AUTHORED, obj_bytes(r))
        elif k == "diagnosis":
            r = diagnosis(self.plan)
            write_new(w / DIAG, obj_bytes(r))
        else:
            r = getattr(self, "run_" + k)(w)
        return {"observed": r, "after": self.plan[k]["after"], "scope": self.plan[k]["scope"],
                "private_inventory": tree_inventory(w, output=True)}

    def execute(self, dst):
        dst.mkdir(mode=0o700)
        work = dst / PRIVATE
        work.mkdir(mode=0o700)
        done, pending = {}, {}
        with ThreadPoolExecutor(max_workers=self.args.jobs) as pool:
            while done.keys() != self.plan.keys():
                ready = [k for k, info in self.plan.items() if k not in done and k not in pending.values()
                         and set(info["after"]) <= done.keys()]
                for k in ready[:self.args.jobs - len(pending)]:
                    pending[pool.submit(self.run_stage, k, work)] = k
                need(pending, "invalid dependency order")
                subset, _ = wait(pending, return_when=FIRST_COMPLETED)
                for job in sorted(subset, key=pending.__getitem__):
                    done[pending.pop(job)] = job.result()
        need((self.inputs, self.code, self.controls)
             == (self.snapshot_inputs(), self.snapshot_code(), self.snapshot_controls())
             and self.frozen == {k: check_revision(v, k) for k,v in self.repos.items()},
             "input changed during replay")
        write_new(dst / MATRIX, self.matrix)
        write_new(dst / WARNING, b"BLOCKER 001 / NO_GO\nComponent-only evidence. No physical media or driving.\n")
        r = {"schema": SCHEMA, "base_commit": BASE, "profile": self.args.profile, "release": NO_GO,
             "baselines": {k: {"git": HISTORICAL[k], "manifest_sha256": HISTORICAL_MANIFESTS[k], "files": n}
                           for k,n in self.frozen.items()},
             "input_files": self.inputs, "reviewed_component_code": self.code, "review_controls": self.controls,
             "stages": done, "role_status": role_status(done), "acceptance": old.ARCH_SCOPE,
             "gates_promoted": [], **FLAGS}
        write_new(dst / REPORT, obj_bytes(r))
        need(held_report(dst) == r, "held report readback differs")
        return r


def main(argv=None):
    p = ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("plan", "run", "verify", "compare", "diagnose", "query-binding", "release-guard"))
    p.add_argument("--profile", choices=tuple(PROFILES), default="campaign")
    p.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    p.add_argument("--output", type=Path)
    p.add_argument("--other", type=Path)
    p.add_argument("--binding", choices=("road-seam", "corner-owner"))
    p.add_argument("--source-sha256")
    p.add_argument("--target-sha256")
    for k in ("owner", "side", "tag"):
        p.add_argument("--" + k, type=int)
    for k in (*COMMON, *sorted({t for _, inputs, _ in NODE.values() for t in inputs})):
        p.add_argument("--" + k.replace("_", "-"), type=Path)
    a = p.parse_args(argv)
    try:
        if a.action == "release-guard":
            sys.stdout.buffer.write(obj_bytes({"release": NO_GO, **FLAGS}))
            return 3
        if a.action == "plan":
            r = {"schema": SCHEMA, "profile": a.profile, "required_common_inputs": list(COMMON),
                 "release": NO_GO, "stages": plan(a.profile)}
        else:
            need(a.output is not None, "missing private output path")
            out = plain(a.output)
            if a.action == "compare":
                need(a.other is not None, "missing second output")
                r = compare(out, a.other)
            elif a.action == "diagnose":
                r = diagnosis(held_report(out)["stages"])
            elif a.action == "query-binding":
                r = query(out, a.binding, a.source_sha256, a.target_sha256, a.owner, a.side, a.tag)
            else:
                need(out.parent.is_dir() and out.name.endswith(".NON_DRIVABLE"), "expected private .NON_DRIVABLE output")
                if a.action == "run":
                    need(not os.path.lexists(out), "will not replace existing held output")
                else:
                    need(out.is_dir(), "prior held output missing")
                runner = Replay(a)
                with tempfile.TemporaryDirectory(dir=out.parent, prefix=".omega015-") as td:
                    stage = Path(td) / "new.NON_DRIVABLE"
                    r = runner.execute(stage)
                    if a.action == "run":
                        publish(stage, out)
                    else:
                        r = {**compare(out, stage), "fresh_rebuild_performed": True}
        sys.stdout.buffer.write(obj_bytes(r))
        return 0
    except (OSError, ValueError, TypeError, KeyError, struct.error, zlib.error, subprocess.SubprocessError) as e:
        print("OMEGA 015 HOLD: " + str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
