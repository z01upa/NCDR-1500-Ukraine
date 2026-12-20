#!/usr/bin/env python3
"""OMEGA 014 private replay and typed data handoffs; never a driver, live CE or ISO publisher."""
from argparse import ArgumentParser
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import zlib

from physical_handoff_014 import address_binding, directed_corners, rebind_layouts, translate_slots

HERE = Path(__file__).resolve().parent
CAMPAIGN = HERE.parent
TREE = Path("research/omega-native-open-blocker-001")
BASE = "288cf80cd6c202a3af82839ab9ba3f97dd750842"
MANIFEST = "117f258a5ff7524ad10344df6debc21e323c3347b5393e846fafc92f09729726"
OLD_HELPER = CAMPAIGN.parent / "omega_absolute_013/integration/map_factory_013.py"
HELPER_SHA = "93afbbea6f498a22018e12b42eacaa4ae8ad1449b549b57f19e32981865ab257"
LOCK = HERE / "LANE-PINS-014.json"
LOCK_SCHEMA = "omega014-fixed-entrypoints-v1"
SCHEMA = "omega014-held-components-and-rebindings-v1"
REPORT = "FULL-CHAIN-014.json"
PRIVATE = "private.NON_DRIVABLE"
REMAP = "LOCAL-TURN-REMAPPING-014.json"
ADDRESS = "S8-PHYSICAL-BINDINGS-014.json"
ORIGINAL = "ORIGINAL-SOURCE-BINDING-014.json"
ADDRESS_QUERIES = "AUTHOR-ADDRESS-QUERY-014.json"
CORNERS = "EXPLICIT-CORNER-HANDOFF-014.json"
raw = OLD_HELPER.read_bytes()
if hashlib.sha256(raw).hexdigest() != HELPER_SHA:
    raise SystemExit("OMEGA 014 HOLD: frozen 013 helper changed")
prior = types.ModuleType("omega013_frozen_transactions")
prior.__file__ = str(OLD_HELPER)
exec(compile(raw, str(OLD_HELPER), "exec"), prior.__dict__)
symbols = ("Refused", "need", "sha", "obj_bytes", "strict_load", "is_hash", "plain",
           "safe_key", "file_record", "pinned", "tree_inventory", "git", "publish",
           "write_new", "NO_GO", "MATRIX", "MATRIX_SHA", "GRAPH", "FEA", "CAPSULE_DIR",
           "PAIR_DIR", "PAIR_MP0", "PAIR_FEA", "COARSE_FEA", "BASE_HELD", "INPUT_FILES")
globals().update({k: getattr(prior,k) for k in symbols})
HISTORICAL = {**prior.REVS, "013": BASE}
HISTORICAL_MANIFESTS = {**prior.MANIFESTS, "013": MANIFEST}
ROLES = ("CL", "CT", "CTY", "FEA", "IL", "IOF", "MP0", "PDX", "RD", "RL", "RT", "ZONE.CFG")
ENTRY = {
    "sh4": "sh4/sh4_context_014.py",
    "storage": "storage/medium_generation_014.py",
    "road": "road/author_turn_014.py",
    "resources": "resources/s8_evidence_014.py",
    "corners": "resources/corners_wire_014.py",
    "navigation": "navigation/native_route_join_014.py",
}
STAGES = {
    "h26": ((), ("repo_008", "repo_009", "h26_zip", "mf002_zip"),
            "unchanged strict H26 and exact eight held roles"),
    "revision-control": (("h26",), ("repo_009", "mf002_zip"),
                         "real previous same-body MP0 cannot substitute for strict H26"),
    "coarse-baseline": (("h26",), ("repo_011", "h26_zip", "mf002_zip", "benelux", "decoded", "modules"),
                        "rebuild inherited separate preview on strict MP0, not a new Atlas proof"),
    "graphics-binding": (("coarse-baseline",), (),
                         "resolve actual held/preview FEA bytes separately; no author acceptance"),
    "sh4": ((), ("toolchain_root", "comparison_root"),
            "cooperative standalone authored fixture and independent architecture reference, no CE"),
    "storage": ((), ("benelux", "toolchain_root", "comparison_root", "sh4cc_root"),
                "authored virtual optical lifecycle only, no live Windows CE storage"),
    "road": ((), ("modules",),
             "separate fictional decoded layouts, no change to held H26 or route permissions"),
    "resources": (("h26",), ("modules",),
                  "separate author-address fixtures with evidence and original numerical components"),
    "corners": ((), ("modules",),
                "separate fictional explicit IOF+IL bodies; no OEM headers or H26 resources"),
    "navigation": ((), ("benelux", "modules"),
                   "stock local original-address/route component, not live RouteCalculation"),
    "original-binding": (("storage", "navigation"), ("benelux",),
                         "independently verify original medium and complete MP0 from actual bytes"),
    "typed-rebinding": (("road", "resources", "corners"), (),
                        "consume actual decoded pages; keep synthetic graphs and strict H26 disjoint"),
}
PROFILES = {
    "campaign": ("revision-control", "graphics-binding", "sh4", "original-binding", "typed-rebinding"),
    "compiler": ("revision-control", "typed-rebinding"),
    "held": ("revision-control",),
    "visual": ("graphics-binding",),
    "architecture": ("sh4",),
    "optical": ("storage",),
    "original": ("original-binding",),
    "road": ("road",),
    "resources": ("resources", "corners"),
    "navigation": ("navigation",),
}

ROAD_OUT = "turn-fixture.NON_DRIVABLE"
ROAD_PAGES = {key: "SYNTHETIC-TURN-" + key + ".NON_DRIVABLE.page" for key in "AB"}
ADDRESS_OUT = "address-fixture.NON_DRIVABLE.s8"
CORNERS_OUT = "corner-fixture.NON_DRIVABLE.corners"
ARCH_SCOPE = {
    "groups": 31, "historical": 17, "matrix_sha256": MATRIX_SHA,
    "scoped_inherited": ["B01", "D05"], "new_full": 0,
}
NO_OUTPUT_FLAGS = {
    "installable": False,
    "media_created": False,
    "native_route": False,
    "same_live_session": False,
    "physical_observation": False,
}


def plan(profile):
    todo = list(PROFILES[profile])
    out = {}
    while todo:
        stage = todo.pop()
        if stage in out:
            continue
        after, inputs, scope = STAGES[stage]
        out[stage] = {"after": list(after), "inputs": list(inputs), "scope": scope}
        todo.extend(after)
    return out


def check_revision(repo, rev):
    if rev != "013":
        return prior.check_revision(repo, rev)
    need(git(repo, "rev-parse", "HEAD").strip() == BASE, "incorrect frozen 013 revision")
    delta = git(repo, "status", "--porcelain=v1", "--untracked-files=all", "--",
                "src", "research", "AGENTS.md", "README.md",
                ":(exclude)research/omega-native-open-blocker-001/omega_absolute_014")
    need(not delta, "reviewed predecessor source drift in 013")
    base = repo / TREE / "omega_absolute_013"
    body = strict_load(pinned(base / "SHA256-MANIFEST.json", MANIFEST, data=True)[1])
    need(type(body["files"]) is dict and len(body["files"]) == 82,
         "bad frozen 013 manifest")
    for name, rec in sorted(body["files"].items()):
        need(safe_key(name) and file_record(base / name)[0] == rec, "frozen 013 member differs: " + name)
    return len(body["files"])


def require_no_go(data):
    statuses = [data[k] for k in ("release", "status") if k in data]
    need(all(v in (NO_GO, "NO_GO") for v in statuses)
         and all(data[k] == [] for k in ("gates_promoted", "accepted_gates", "new_acceptance_criteria")
                 if k in data), "peer evidence tried to promote a gate")
    for flag in ("installable", "iso", "iso_created", "physical_test", "media_created",
                 "physical_observation", "live_ce_run", "live_windows_ce", "live_W32A",
                 "live_w32a", "live_atlas", "live_atlas_frame", "live_route",
                 "native_SetDestination_or_RouteCalculation", "route_calculation_or_SetDestination",
                 "author_H26_modified", "map_or_iso_created"):
        if flag in data:
            need(data[flag] is False, "peer evidence exceeded held scope: " + flag)


def held_report(root):
    root = plain(root)
    need(root.name.endswith(".NON_DRIVABLE"), "not a private OMEGA 014 directory")
    r = strict_load(file_record(root / REPORT, data=True)[1])
    need(r["schema"] == SCHEMA and r["base_commit"] == BASE and r["release"] == NO_GO
         and r["gates_promoted"] == [] and r["acceptance"] == ARCH_SCOPE
         and all(r[k] is v for k, v in NO_OUTPUT_FLAGS.items()), "not a held 014 report")
    pinned(root / MATRIX, MATRIX_SHA)
    need(r["profile"] in PROFILES and set(r["stages"]) == set(plan(r["profile"])),
         "held output omitted or added stages")
    for lane, row in r["stages"].items():
        need(tree_inventory(root / PRIVATE / lane, output=True) == row["private_inventory"],
             "actual completed stage bytes differ: " + lane)
    need({x.name for x in root.iterdir()} == {PRIVATE, MATRIX, REPORT, "DO-NOT-INSTALL.txt"} and
         {x.name for x in (root / PRIVATE).iterdir()} == set(r["stages"]),
         "unexpected held files or a stage disappeared")
    need(r["role_status"] == role_status(r["stages"]), "held role report disagrees with build")
    return r


def role_status(stages):
    if "h26" not in stages:
        return {k: "not-in-this-profile" for k in ROLES}
    fact = stages["h26"]["observed"]
    need(set(fact["roles"]) == set(ROLES) and set(fact["held_roles"]) == set(BASE_HELD)
         and fact["strict_graph"] == GRAPH and fact["physical_s5_basis"] == 116090,
         "strict graph and twelve production roles no longer held")
    return {k: ("held-disabled" if k in BASE_HELD
                else "partial-not-emitted" if k == "PDX" else "not-emitted") for k in ROLES}


def compare(a, b):
    a, b = plain(a), plain(b)
    need(a != b, "two independently created private outputs required")
    ra, rb = held_report(a), held_report(b)
    need(ra == rb, "independent campaign receipt differs")
    xa, xb = tree_inventory(a, output=True), tree_inventory(b, output=True)
    need(xa == xb, "private output inventory differs")
    for name in xa["files"]:
        with (a / name).open("rb") as f, (b / name).open("rb") as g:
            for piece in iter(lambda: f.read(1024 ** 2), b""):
                need(piece == g.read(len(piece)), "private output has differing bytes: " + name)
            need(not g.read(1), "second output has excess bytes: " + name)
    return {"schema": SCHEMA, "same_actual_bytes": True,
            "identical_files": len(xa["files"]),
            "identical_bytes": sum(x["bytes"] for x in xa["files"].values()),
            "receipt_sha256": xa["files"][REPORT]["sha256"], "profile": ra["profile"],
            "stages": sorted(ra["stages"]), "gates_promoted": [], "release": NO_GO}


def road_pages(path):
    docs = strict_load(file_record(path / "binding.json", data=True)[1])
    need(is_hash(docs["fixture_sha256"]) and set(docs["layouts"]) == {"A", "B"},
         "two exact fictional rebind layouts required")
    need({p.name for p in path.iterdir()} == {"binding.json", *ROAD_PAGES.values()},
         "unexpected binary from fictional road tool")
    return [pinned(path / ROAD_PAGES[k], docs["layouts"][k]["page_sha256"], data=True)[1] for k in "AB"]


def address_pages(path, raw_receipt):
    need(file_record(path / "RECEIPT.json", data=True)[1] == raw_receipt,
         "address stdout and materialized receipt disagree")
    names = {f.name for f in path.iterdir()}
    a = {n.removeprefix("BASELINE-") for n in names if n.startswith("BASELINE-")}
    b = {n.removeprefix("AUTHORED-") for n in names if n.startswith("AUTHORED-")}
    proof = strict_load(raw_receipt)
    need(a and a == b and names == {"RECEIPT.json", *("BASELINE-" + n for n in a),
                                   *("AUTHORED-" + n for n in b)} and
         all(n.endswith(".raw") and n[:-4].isdigit() and len(n) < 10 for n in a),
         "invalid paired materialized author address output")
    result = {n[:-4]: address_binding(file_record(path / ("BASELINE-" + n), data=True)[1],
                                        file_record(path / ("AUTHORED-" + n), data=True)[1])
              for n in sorted(a)}
    need(proof["files"] == {p: file_record(path / p)[0]["sha256"] for p in names - {"RECEIPT.json"}}
         and proof["S8_rows"] == sum(x["authored_s8_rows"] for x in result.values())
         and proof["physical_S5"] == sum(x["physical_s5_rows"] for x in result.values()),
         "address report differs from actual physical page readback")
    return result


def corner_readback(path, raw_receipt):
    names = {"IL.DIRECTED.body", "IOF.EXPLICIT.body"}
    need({f.name for f in path.iterdir()} == {"RECEIPT.json", *names}
         and file_record(path / "RECEIPT.json", data=True)[1] == raw_receipt,
         "not exact separately materialized corner bodies")
    r = strict_load(raw_receipt)
    need(r["schema"] == "omega014-explicit-directed-corners-v1" and r["base"] == BASE
         and r["real_resources_emitted"] == 0 and r["implicit_mode"] is False
         and r["outputs_are_bodies_without_OEM_header"] is True and r["automatic_selection"] is False
         and is_hash(r["baseline_graph_sha256"]) and set(r["files"]) == names,
         "corner body scope or exact graph assertion differs")
    b = {k: pinned(path / k, r["files"][k], data=True)[1] for k in names}
    lists = directed_corners(b["IOF.EXPLICIT.body"], b["IL.DIRECTED.body"], 4)
    native = r["native"]
    need(lists == r["independently_decoded_lists"] and native["state"] == "executed_detached_unchanged_stock"
         and native["explicit_IOF_owners"] == len(lists)
         and native["IL_rows"] == sum(len(v) for v in lists.values()),
         "actual corner body consumers do not match detached unchanged stock")
    by_pair = {(int(owner), target): key for owner, rows in lists.items() for target,key,_ in rows}
    need((2,0) not in by_pair and (0,2) in by_pair and by_pair[0,1] != by_pair[1,0]
         and set(by_pair.values()) == set(r["exact_physical_heads"].values()),
         "corner fixture is missing directional or physical head control")
    return {"fictional_corner_graph_sha256": r["baseline_graph_sha256"], "directed_lists": lists,
            "physical_head_count": len(r["exact_physical_heads"]), "only_explicit_bodies": True,
            "author_H26_modified": False}


def original_binding(iso, storage, navigation):
    """Proof of a common read-only source. It does not pass a locator to NaviDB."""
    want = {"bytes": INPUT_FILES["benelux"][0], "sha256": INPUT_FILES["benelux"][1]}
    need(storage["original"] == {**want, "unchanged": True}
         and navigation["original_BeNeLux_iso_sha256"] == want["sha256"]
         and navigation["original_MP0_sha256"] == prior.ORIGINAL_MP0,
         "storage and navigation did not use the exact same original source")
    with iso.open("rb") as stream:
        start, size, directory = prior.witness_mp0(stream)
        need((start, size, directory) == (prior.ORIGINAL_MP0_LBA, prior.ORIGINAL_MP0_BYTES, False),
             "independent original MP0 path or extent differs")
        stream.seek(start * prior.SECTOR)
        h = hashlib.sha256()
        remaining = size
        while remaining:
            data = stream.read(min(1024**2, remaining))
            need(data, "short original MP0 body")
            h.update(data)
            remaining -= len(data)
        need(h.hexdigest() == prior.ORIGINAL_MP0, "actual original MP0 does not match navigation input")
        files = storage["independent"]["files"]
        mp0 = [r for r in files if r["resource"] == "BNLZ.MP0"]
        fea = [r for r in files if r["resource"] == "BNLZ.FEA"]
        need(len(mp0) == len(fea) == 1
             and (mp0[0]["lba"], mp0[0]["bytes"]) == (start, size)
             and (fea[0]["lba"], fea[0]["bytes"]) == (20914, 37683255),
             "guest MP0 or FEA is not the independently identified original member")
        mp0_proof = storage["independent"]["mp0_window"]
        need((mp0_proof["offset"], mp0_proof["bytes"]) == (4085, 61),
             "new cross-sector window does not have the expected bounds")
        stream.seek(start * prior.SECTOR + 4085)
        crossing = stream.read(61)
        need(len(crossing) == 61 and sha(crossing) == mp0_proof["sha256"],
             "guest MP0 window does not match actual bytes")
        f = storage["independent"]["fea_cell"]
        need((f["offset"], f["stored"], f["logical"], f["level"], f["ordinal"])
             == (29155005, 2917, 5172, 1, 53586), "new optical evidence changed its exact FEA anchor")
        stream.seek(20914 * prior.SECTOR + 29155005)
        packed = stream.read(2917)
        dec = zlib.decompressobj()
        surface_input = dec.decompress(packed, 5173)
        need(len(packed) == 2917 and len(surface_input) == 5172 and dec.eof
             and not dec.unconsumed_tail and not dec.unused_data
             and sha(packed) == f["stored_sha256"] == "38c314edf53d4d71505a92af970e4dcfb668961ba69d6c2e94fd43157c4acfa0"
             and sha(surface_input) == f["logical_sha256"] == "bcc3eae4e45eb7e90c533e24b87d886e25d3c0e7ca8abfcfbbc1275f7f495edc",
             "original FEA anchor does not match exact 013 decompressor input lineage")
    versions = storage["versions"]
    need([x["version"] for x in versions] == ["10.0.13","11.1.4"], "two exact authored guest platforms required")
    for row in versions:
        need(row["actual_eject_and_reinsert"] is True and row["backend_read_only"] is True
             and [x["catalog_namespace"] for x in row["snapshots"]] == ["Primary", "Joliet"]
             and all(x["mp0_window"] == mp0_proof and x["fea_stored_sha256"] == f["stored_sha256"]
                     and x["fea_logical_sha256"] == f["logical_sha256"] for x in row["snapshots"]),
             "pre/post remount guest data did not match exact original bytes")
    return {"original_iso_sha256": want["sha256"], "original_mp0_sha256": h.hexdigest(),
            "original_mp0_bytes": size, "independently_resolved_mp0_lba": start,
            "matched_mp0_window_from_storage": mp0_proof, "guest_mp0_windows_reconciled": 4,
            "guest_fea_samples_reconciled": 4, "exact_previous_fea_logical_sha256": f["logical_sha256"],
            "live_fea_pipeline": False, "original_bytes_were_passed_to_live_navigation": False,
            "same_live_session": False}


def query(root, mode, source, target, head, edge, side, slot, owner=None, target_owner=None):
    r = held_report(root)
    w = root / PRIVATE
    if mode in ("held", "preview-200k"):
        need(source == GRAPH and target is None and "graphics-binding" in r["stages"],
             "visual binding requires exact strict MP0 and rebuilt display handoff")
        held = w / "h26" / PAIR_DIR
        preview = w / "graphics-binding"
        pairs = prior.bound_pair_files(held, preview)
        return {"binding": mode, "graph_sha256": GRAPH, "members": pairs[mode],
                "held_navigation_resource_replaced": False, "release": NO_GO}
    need("typed-rebinding" in r["stages"], "this profile did not run typed rebinding")
    d = w / "typed-rebinding"
    if mode == "road-slot":
        fresh = rebind_layouts(*road_pages(w / "road" / ROAD_OUT))
        need(fresh == strict_load(file_record(d / REMAP, data=True)[1]), "persisted rebind differs")
        return {"binding": mode, **translate_slots(fresh, source, target, head, edge, side, slot),
                "release": NO_GO}
    if mode == "corner-fixture":
        fresh = corner_readback(w / "corners" / CORNERS_OUT,
                                file_record(w / "corners" / "exact-stdout.receipt.json", data=True)[1])
        need(fresh == strict_load(file_record(d / CORNERS, data=True)[1])
             and source == fresh["fictional_corner_graph_sha256"] and target is None
             and type(owner) is int and type(target_owner) is int
             and str(owner) in fresh["directed_lists"] and str(target_owner) in fresh["directed_lists"],
             "corner query requires exact separate graph and typed owner/target")
        found = [r for r in fresh["directed_lists"][str(owner)] if r[0] == target_owner]
        need(len(found) <= 1, "directed corner is not unique")
        return {"binding": mode, "fictional_corner_graph_sha256": source, "owner": owner,
                "target_owner": target_owner, "record": found[0] if found else None, "release": NO_GO}
    need(mode == "address-fixture" and target is None and is_hash(source),
         "address binding requires exact fictional baseline page digest")
    raw = file_record(w / "resources" / "exact-stdout.receipt.json", data=True)[1]
    fresh = address_pages(w / "resources" / ADDRESS_OUT, raw)
    need(fresh == strict_load(file_record(d / ADDRESS, data=True)[1]), "persisted address binding differs")
    if source == strict_load(raw)["graph_sha256"]:
        return {"binding": mode, "graph_sha256": source, "pages": fresh,
                "exact_offline_queries": strict_load(file_record(w / "resources" / ADDRESS_QUERIES, data=True)[1]),
                "release": NO_GO}
    matches = [r for r in fresh.values() if r["baseline_sha256"] == source]
    need(len(matches) == 1, "address graph is absent, ambiguous or belongs to another profile")
    return {"binding": mode, **matches[0], "release": NO_GO}


class Replay(prior.Replay):
    def __init__(self, args):
        self.args = args
        self.plan = plan(args.profile)
        names = {"repo_013", "repo_012"} | {k for v in self.plan.values() for k in v["inputs"]}
        missing = sorted(k for k in names if getattr(args, k) is None)
        need(not missing, "missing input(s): " + ", ".join(missing))
        self.paths = {k: plain(getattr(args, k)) for k in names}
        self.repos = {k[5:]: v for k, v in self.paths.items() if k.startswith("repo_")}
        if "decoded" in self.paths:
            self.paths["rom"] = self.paths["decoded"] / "addressed_image.bin"
            self.paths["rom_map"] = self.paths["decoded"] / "address_map.json"
        if "toolchain_root" in self.paths:
            self.paths["qemu"] = self.paths["toolchain_root"] / "usr/bin/qemu-system-sh4"
        self.frozen = {k: check_revision(v, k) for k, v in sorted(self.repos.items())}
        base = self.repos["013"] / TREE / "omega_absolute_008/release-engineering"
        self.matrix = pinned(base / "ACCEPTANCE-008.json", MATRIX_SHA, data=True)[1]
        m = strict_load(self.matrix)
        need(len(m["gates"]) == 31 and len(m["historical_crosswalk"]) == 17
             and m["passed_scoped"] == ["B01", "D05"] and m["full_release_gates_confirmed"] == 0,
             "frozen matrix changed scope")
        self.lock = strict_load(file_record(LOCK, data=True)[1])
        need(set(self.lock) == {"schema", "base", "lanes"} and self.lock["schema"] == LOCK_SCHEMA
             and self.lock["base"] == BASE and set(ENTRY) == set(self.lock["lanes"]),
             "invalid OMEGA 014 reviewed component lock")
        self.inputs = self.snapshot_inputs()
        self.code = self.snapshot_code()
        self.controls = self.snapshot_controls()

    def snapshot_controls(self):
        r = super().snapshot_controls()
        r["frozen_013_wrapper"] = r.pop("wrapper")
        r["frozen_013_lock"] = r.pop("locks")
        r.update({"wrapper": file_record(__file__)[0], "locks": file_record(LOCK)[0],
                  "frozen_013_helper": pinned(OLD_HELPER, HELPER_SHA)[0],
                  "physical_handoff": file_record(HERE / "physical_handoff_014.py")[0]})
        return r

    def snapshot_code(self):
        r = {}
        for lane in sorted(set(self.plan) & ENTRY.keys()):
            value = self.lock["lanes"][lane]
            need(set(value) == {"code", "stdout_sha256"} and is_hash(value["stdout_sha256"])
                 and ENTRY[lane] in value["code"], "incorrect peer lock: " + lane)
            for name, digest in value["code"].items():
                need(safe_key(name) and name.startswith(ENTRY[lane].split("/",1)[0] + "/") and is_hash(digest),
                     "incorrect reviewed component path")
                actual = pinned(CAMPAIGN / name, digest)[0]
                need(name not in r or r[name] == actual, "shared code pin disagree")
                r[name] = actual
        return r

    def actual(self, lane, args, dest):
        lock = self.lock["lanes"][lane]
        path = CAMPAIGN / ENTRY[lane]
        pinned(path, lock["code"][ENTRY[lane]])
        r, raw = self.child(path, args, dest, lock["stdout_sha256"], timeout=1500)
        require_no_go(r)
        write_new(dest / "exact-stdout.receipt.json", raw)
        return r, raw

    def run_sh4(self, w):
        p = self.paths
        r, raw = self.actual("sh4", ("--toolchain-root", p["toolchain_root"], "--comparison-root",
                                    p["comparison_root"], "--require-full-match"), w)
        need(r["schema"] == "omega014-sh4-coop-context-v1" and r["gates_promoted"] == []
             and r["live_ce_run"] is False and r["all_documented_words_matched"] is True
             and r["all_negative_controls_detected"] is True,
             "not the reviewed independent cooperative architecture control")
        return {"context_fixture_only": True, "live_windows_ce": False, "receipt_sha256": sha(raw)}

    def run_storage(self, w):
        p = self.paths
        r, raw = self.actual("storage", ("--repo", self.repos["013"], "--original", p["benelux"],
            "--toolchain-root", p["toolchain_root"], "--sh4cc-root", p["sh4cc_root"],
            "--comparison-root", p["comparison_root"]), w)
        need(r["evidence"] == "authored-optical-lifecycle" and r["base_commit"] == BASE
             and r["status"] == NO_GO and r["pre_post_equal"] is True and bool(r["independent"]["files"])
             and all(r[k] is False for k in ("live_filesys", "live_w32a", "live_windows_ce", "live_cdfs",
                                           "live_data_manager", "live_atlas", "physical", "iso_created")),
             "not the reviewed separate optical lifecycle evidence")
        return {"authored_guest_only": True, "live_w32a": False, "receipt_sha256": sha(raw)}

    def run_road(self, w):
        r, raw = self.actual("road", ("--repo", self.repos["013"], "--modules", self.paths["modules"],
                                      "--private-output", w / ROAD_OUT), w)
        left, right = road_pages(w / ROAD_OUT)
        need(left != right and r["schema"] == "omega014-author-turn-receipt-v1" and r["base_git"] == BASE
             and r["status"] == NO_GO and all(r[k] is False for k in
                    ("live_route_or_permissions_proven", "H26_or_original_used", "iso_written"))
             and r["private_binding"] == strict_load(file_record(w / ROAD_OUT / "binding.json", data=True)[1]),
             "not distinct fictional turn layouts of exact published scope")
        return {"fictional_only": True, "held_h26_changed": False, "receipt_sha256": sha(raw)}

    def run_resources(self, w, h26):
        r, raw = self.actual("resources", ("build", "--repo", self.repos["013"], "--modules",
            self.paths["modules"], "--held", h26 / CAPSULE_DIR, "--out", w / ADDRESS_OUT), w)
        readback = address_pages(w / ADDRESS_OUT, raw)
        need(r["schema"] == "omega014-evidence-bound-s8-v1" and r["base"] == BASE and r["status"] == NO_GO
             and r["scope"] == "OMEGA014-FICTIONAL-NONDRIVABLE" and r["real_production_artifacts"] == 0
             and r["accepted_gates"] == [] and is_hash(r["graph_sha256"])
             and r["held_h26"]["mp0_sha256"] == GRAPH
             and r["held_h26"]["physical"] == {"S5": 116090, "S7": 44204, "S8": 0, "S9": 0}
             and r["held_h26"]["new_S8_S9_rows_emitted"] == 0 and r["held_h26"][
                 "independent_side_approach_and_offset_manifest_available"] is False,
             "address results crossed the fictional/held provenance boundary")
        q = self.address_lookups(w, r)
        write_new(w / ADDRESS_QUERIES, obj_bytes(q))
        pinned(h26 / PAIR_DIR / PAIR_MP0, GRAPH)
        return {"paired_fictional_address_pages": len(readback),
                "fictional_s8_rows": sum(x["authored_s8_rows"] for x in readback.values()),
                "held_h26_changed": False, "query_binding": q, "receipt_sha256": sha(raw)}

    def address_lookups(self, w, receipt):
        native = receipt["native"]
        need(native["state"] == "executed_detached_unchanged_stock" and native["live_provider"] is False
             and native["completed_destination"] is False and len(native["positives"]) > 0,
             "not the recorded detached address component")
        by_query = {(v["city"], v["rd"], v["number"]): v for v in native["positives"]}
        need(len(by_query) == len(native["positives"]) and len(by_query) == receipt["emitted_numeric_claims"],
             "not all compiled addresses received a distinct native result")
        graph = receipt["graph_sha256"]
        def invoke(city, rd, n, wanted):
            return self.process(CAMPAIGN / ENTRY["resources"],
                ("lookup", "--repo", self.repos["013"], "--out", w / ADDRESS_OUT,
                 "--graph-sha256", wanted, "--city", city, "--rd", rd, "--number", n), w, timeout=90)
        actual = []
        for city, rd, n in ((10,0,100), (11,1,100), (11,0,100)):
            cp = invoke(city,rd,n,graph)
            need(cp.returncode == 0, "exact compiled address consumer refused")
            r = strict_load(cp.stdout)
            need(r["scope"] == "fictional_offline_s8_byte_reader" and r["graph_sha256"] == graph
                 and r["live_provider"] is False and r["usable_for_navigation"] is False
                 and r["match"] == by_query.get((city,rd,n)),
                 "actual compiled address consumer and detached stock result differ")
            actual.append({"query": [city,rd,n], "match": r["match"]})
        a, b, negative = actual
        need(a["match"]["physical_s5_key"] != b["match"]["physical_s5_key"]
             and negative["match"] is None, "missing disjoint-city key witnesses")
        stale = invoke(10,0,100,GRAPH)
        need(stale.returncode == 2 and not stale.stdout and
             b"different physical graph revision" in stale.stderr,
             "real held graph substituted for independent fictional address graph")
        return {"fictional_graph_sha256": graph, "exact_readbacks": actual,
                "real_strict_h26_sha_rejected_by_consumer": True, "graph_rebound_into_h26": False}

    def run_corners(self, w):
        r, raw = self.actual("corners", ("--repo", self.repos["013"], "--modules",
                                        self.paths["modules"], "--out", w / CORNERS_OUT), w)
        bound = corner_readback(w / CORNERS_OUT, raw)
        return {"fixture_owners": len(bound["directed_lists"]), "headerless_only": True,
                "explicit_rows": sum(len(v) for v in bound["directed_lists"].values()),
                "held_h26_changed": False, "receipt_sha256": sha(raw)}

    def run_navigation(self, w):
        r, raw = self.actual("navigation", ("--repo", self.repos["013"], "--modules", self.paths["modules"],
            "--original", self.paths["benelux"]), w)
        need(r["schema"] == "omega014-native-route-join-v1" and r["base_commit"] == BASE
             and r["release"] == NO_GO and r["gates_promoted"] == []
             and r["native_SetDestination_or_RouteCalculation"] is False,
             "not the reviewed original route component")
        return {"detached_stock_component_only": True, "live_route": False, "receipt_sha256": sha(raw)}

    def original_stage(self, w, work):
        def receipt(stage):
            return strict_load(pinned(work / stage / "exact-stdout.receipt.json",
                self.lock["lanes"][stage]["stdout_sha256"], data=True)[1])
        r = original_binding(self.paths["benelux"], receipt("storage"), receipt("navigation"))
        write_new(w / ORIGINAL, obj_bytes(r))
        return r

    def typed_stage(self, w, work):
        road = rebind_layouts(*road_pages(work / "road" / ROAD_OUT))
        res = address_pages(work / "resources" / ADDRESS_OUT,
            pinned(work / "resources" / "exact-stdout.receipt.json",
                self.lock["lanes"]["resources"]["stdout_sha256"], data=True)[1])
        corners = corner_readback(work / "corners" / CORNERS_OUT,
            pinned(work / "corners" / "exact-stdout.receipt.json",
                   self.lock["lanes"]["corners"]["stdout_sha256"], data=True)[1])
        c = corners["fictional_corner_graph_sha256"]
        addr_hashes = {r[k] for r in res.values() for k in ("baseline_sha256", "s8_page_sha256")}
        addr_graph = strict_load(file_record(work / "resources" / "exact-stdout.receipt.json", data=True)[1])["graph_sha256"]
        need(c not in (GRAPH, prior.ORIGINAL_MP0, road["layout_a_sha256"], road["layout_b_sha256"], addr_graph),
             "corner graph cannot replace another independent physical profile")
        need(len(addr_hashes) == 2 * len(res) and not addr_hashes.intersection(
             (GRAPH, prior.ORIGINAL_MP0, road["layout_a_sha256"], road["layout_b_sha256"], c)),
             "experimental fixture bindings unexpectedly collide with another exact profile")
        write_new(w / REMAP, obj_bytes(road))
        write_new(w / ADDRESS, obj_bytes(res))
        write_new(w / CORNERS, obj_bytes(corners))
        return {"real_rebound_local_slots": road["moved_slots_count"], "real_address_page_handoffs": len(res),
                "separate_corner_graph_sha256": c, "physical_cross_profile_substitution_allowed": False}

    def run_stage(self, stage, work):
        w = work / stage
        w.mkdir(mode=0o700)
        h26 = work / "h26"
        if stage == "h26":
            r = self.h26(w)
        elif stage == "revision-control":
            r = self.revision_control(w, h26)
        elif stage == "coarse-baseline":
            r = self.coarse_baseline(w, h26)
        elif stage == "graphics-binding":
            r = self.graphics_binding(w, work)
        elif stage == "original-binding":
            r = self.original_stage(w, work)
        elif stage == "typed-rebinding":
            r = self.typed_stage(w, work)
        elif stage == "resources":
            r = self.run_resources(w, h26)
        else:
            r = getattr(self, "run_" + stage)(w)
        return {"observed": r, "after": self.plan[stage]["after"], "scope": self.plan[stage]["scope"],
                "private_inventory": tree_inventory(w, output=True)}

    def execute(self, target):
        target.mkdir(mode=0o700)
        work = target / PRIVATE
        work.mkdir(mode=0o700)
        finished, pending = {}, {}
        with ThreadPoolExecutor(max_workers=self.args.jobs) as pool:
            while set(finished) != set(self.plan):
                ready = sorted(k for k, v in self.plan.items() if k not in finished and k not in pending.values()
                               and set(v["after"]) <= finished.keys())
                for name in ready[:self.args.jobs - len(pending)]:
                    pending[pool.submit(self.run_stage, name, work)] = name
                need(pending, "cyclic or invalid integration schedule")
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for job in sorted(done, key=pending.__getitem__):
                    finished[pending.pop(job)] = job.result()
        need(self.snapshot_controls() == self.controls and self.snapshot_code() == self.code
             and self.snapshot_inputs() == self.inputs
             and self.frozen == {k: check_revision(v, k) for k, v in self.repos.items()},
             "reviewed inputs changed during rebuild")
        write_new(target / MATRIX, self.matrix)
        write_new(target / "DO-NOT-INSTALL.txt", b"BLOCKER 001 / NO_GO\nPrivate component evidence. No ISO or driving.\n")
        r = {"schema": SCHEMA, "base_commit": BASE, "release": NO_GO, "profile": self.args.profile,
             "review_inputs": self.controls, "reviewed_component_code": self.code,
             "baselines": {k: {"git": HISTORICAL[k], "manifest_sha256": HISTORICAL_MANIFESTS[k], "files": n}
                           for k, n in self.frozen.items()},
             "input_files": self.inputs, "stages": finished, "role_status": role_status(finished),
             "acceptance": ARCH_SCOPE, "gates_promoted": [], **NO_OUTPUT_FLAGS}
        write_new(target / REPORT, obj_bytes(r))
        held_report(target)
        return r


def main(argv=None):
    p = ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("plan", "run", "verify", "compare", "query-binding", "release-guard"))
    p.add_argument("--profile", choices=tuple(PROFILES), default="campaign")
    p.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    p.add_argument("--output", type=Path)
    p.add_argument("--other", type=Path)
    p.add_argument("--binding", choices=("held", "preview-200k", "road-slot", "address-fixture", "corner-fixture"))
    p.add_argument("--source-sha256")
    p.add_argument("--target-sha256")
    for option in ("head", "edge", "side", "slot", "owner", "target-owner"):
        p.add_argument("--" + option, type=int)
    for option in ("repo-008", "repo-009", "repo-011", "repo-012", "repo-013",
                   "h26-zip", "mf002-zip", "benelux", "decoded", "modules",
                   "toolchain-root", "comparison-root", "sh4cc-root"):
        p.add_argument("--" + option, type=Path)
    a = p.parse_args(argv)
    try:
        if a.action == "release-guard":
            sys.stdout.buffer.write(obj_bytes({"release": NO_GO, "installable": False, "media_created": False}))
            return 3
        if a.action == "plan":
            r = {"schema": SCHEMA, "profile": a.profile, "stages": plan(a.profile), "release": NO_GO,
                 "required_common_inputs": ["repo_012", "repo_013"]}
        else:
            need(a.output is not None, "missing output path")
            out = plain(a.output)
            if a.action == "compare":
                need(a.other is not None, "missing second fresh output")
                r = compare(out, a.other)
            elif a.action == "query-binding":
                r = query(out, a.binding, a.source_sha256, a.target_sha256, a.head, a.edge,
                          a.side, a.slot, a.owner, a.target_owner)
            else:
                need(out.parent.is_dir() and out.name.endswith(".NON_DRIVABLE"),
                     "expected private .NON_DRIVABLE output")
                if a.action == "run":
                    need(not os.path.lexists(out), "no replacing earlier held output")
                else:
                    need(out.is_dir(), "missing earlier held output")
                runner = Replay(a)
                with tempfile.TemporaryDirectory(prefix=".omega014-", dir=out.parent) as d:
                    stage = Path(d) / "new.NON_DRIVABLE"
                    r = runner.execute(stage)
                    if a.action == "run":
                        publish(stage, out)
                    else:
                        r = compare(stage, out)
                        r["fresh_rebuild_performed"] = True
        sys.stdout.buffer.write(obj_bytes(r))
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as e:
        print("OMEGA 014 HOLD: " + str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
