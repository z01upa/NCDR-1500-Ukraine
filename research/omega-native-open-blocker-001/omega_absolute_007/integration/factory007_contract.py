"""Exact inputs and typed contracts for the OMEGA 007 OFFLINE facade.

This module identifies bytes, not an OEM security token. It cannot author or
activate a native resource, change gates, or create a disc image.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from subprocess import run
import sys

BASE = "2875b66de35029b05fa3d7714e6a9797087bbc90"
ROOT = Path("research/omega-native-open-blocker-001")
PREDECESSOR = "omega_absolute_006"
OLD_TREE = "mf006-replay.NON_DRIVABLE"
OLD_REGISTRY = "LAB-RESOURCE-REGISTRY.json"
FROZEN = "mf005-held-h26-replay"
STRAIGHT = "osm-straight-mp0-detached"
SCHEMA = "omega007-typed-lab-factory-v1"
REFERENCE_SCHEMA = "omega007-frozen-reference-audit-v1"
PLAN_SCHEMA = "omega007-capacity-lower-bound-v1"
EVIDENCE_SCHEMA = "omega007-detached-observations-v1"
STORAGE_QUANTUM = 2048   # an accounting quantum, not an optical geometry claim
NAMES = {
    "bundle":"FACTORY-REGISTRY.json",
    "regression":"FROZEN-REFERENCE-AUDIT.json",
    "capacity":"MEDIA-CAPACITY-PREFLIGHT.json",
    "readback":"MF006-INDEPENDENT-READBACK.json",
    "evidence":"DETACHED-OBSERVATIONS.json",
}
MAX_DOCUMENT = 2 * 2**20
LAB_ROLES = frozenset(("MP0","RT","FEA","RD","CTY","RL","CT","CL"))
TARGETS = ("MP0","RT","FEA","PDX","RD","CTY","RL","IOF","IL","CT","CL","ZONE.CFG")
STATE_HELD = "held_unchanged_binary_no_native_acceptance"
STATE_PARTIAL = "quarantined_or_bounded_evidence_no_complete_resource"
STATE_MISSING = "no_author_resource_or_native_witness"
OPEN = "NO_GO"
NON_RELEASE = {
    "release":"NO_GO", "blocker_001":"OPEN", "installable":False, "drivable":False,
    "native_acceptance_observed":False, "acceptance_gates_upgraded_here":False,
    "iso_created":False, "iso_writer_available":False, "firmware_modified":False,
    "disc_structure_authored":False, "oem_identifier_written":False,
}
ANCESTORS = {
    "H26":"0be0e2a960e89cdad8c0faa69f3219079fdc942f",
    "MF002":"b24d1acd7240f3dbebb9877ef315a343fb6bf12f",
    "MF003":"6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47",
    "MF004":"a3089824ad20ced023a7b29e815beea52d4ed284",
    "OMEGA005":"8d6a884638d8426c2827a63d80ef1a1646106bfc",
    "OMEGA006":BASE,
}
FREEZE = {
    "map_factory_003": ("eba98d85e30248b7709b841340fb967d1a0a4106b2c9eb6681604b2f306ed438", 53),
    "map_factory_004": ("9dc7825d49cec52b6d09c2f727eeea0eb71c537b97a8d848578135096d9a3b5d", 42),
    "omega_absolute_005": ("5ae2604d331e91216493a2113e4da65bfd734d7fb49001aa18a8db336a4c2f20", 80),
    PREDECESSOR: ("fccef49236483f45e4389dc0c23eda8ceadeb307b8bac2bd7100e7dc934407e6", 95),
}
PRIOR_SINGLE = {
    ROOT/"h26_process/TRANSACTION.json":"33994208e69d99d127798e7184a386dc0741e56f62c25075288d23e843fede58",
    ROOT/"h26_process/H26-INDEPENDENT-ACCEPTANCE.json":"9a0698906817d2106c0e4706bcb39e46a7a1176157fafac7400391931c02993b",
    ROOT/"map_factory_002/H26-MAP-FACTORY-002-MANIFEST.json":"da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad",
    Path("research/omega-armageddon/release/RESOURCE-MATRIX.json"):"9e1a92dade59b85668204eafd2c614d3d3d1174bc7d18430fb21258e02e5f439",
}
VALIDATOR = "ff2fa13b2e7bebb18568c7d73b083679c6b9e3a27e9e7bef17f0577f9df08917"
MF006_REGISTRY = "714196373b54634b6f43f8580294ccf588892e059882736d4581edac4527e29d"
GATES = "b613b956c7e4d9a2c9c29a21b6a04316f5b85e89f32e48a91b662e27e6166658"
PUBLISHED_H26_INPUTS = {
    "h26":"a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36",
    "mf002":"65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039",
}
KNOWN = {
    "fea-author-closed-cells":"FEA-AUTHOR-CELL-NATIVE.json",
    "fea-ownership-corpus":"FEA-CELL-CORPUS.json",
    "pdx-native-integer-leaves":"PDX-NATIVE-REGION.json",
    "pdx-secondary-corpus":"PDX-SECONDARY-REPLAY.json",
    "road-ir":"ROAD-IR-MF006.json",
}
WHY = {
    "MP0":"full graph and metric words checked offline; regional identity and genuine stock open unresolved",
    "RT":"typed lookup offsets checked offline; live street search unresolved",
    "FEA":"retained 006 binary; new style/vector probes remain separate; no Atlas pixel witness",
    "PDX":"bounded primary/secondary replay only; authored section construction and complete resource missing",
    "RD":"typed city and S7 associations checked offline; live destination unresolved",
    "CTY":"held city namespace only; region registration unresolved",
    "RL":"held street labels only; live search unresolved",
    "IOF":"complete authored global intersection linkage not verified",
    "IL":"complete authored callable intersection list not verified",
    "CT":"held city lookup only; no active native lookup witness",
    "CL":"held city names and typing only; no active native lookup witness",
    "ZONE.CFG":"authorized new edition or compatible authored region activation not demonstrated",
}
ACCEPT_BY_ROLE = {
    "MP0":[6,7], "FEA":[6,8], "RT":[9], "PDX":[9], "RD":[9,10],
    "CTY":[7,9], "RL":[9], "IOF":[9,10], "IL":[9,10], "CT":[9],
    "CL":[9], "ZONE.CFG":[7],
}
PIN_RE = re.compile(r"[0-9a-f]{64}")
NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")


def need(ok, detail):
    if not ok:
        raise ValueError(detail)


def pinstr(obj):
    return type(obj) is str and PIN_RE.fullmatch(obj) is not None


def digest(raw):
    return sha256(raw).hexdigest()


def canon(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False,
                      separators=(",",":")).encode("ascii")


def pretty(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False, indent=2)+"\n").encode("ascii")


def json_strict(raw):
    def unique(pairs):
        result = dict(pairs)
        need(len(result) == len(pairs), "duplicate JSON field")
        return result
    def not_finite(value):
        raise ValueError("nonfinite JSON: "+value)
    return json.loads(raw,object_pairs_hook=unique,parse_constant=not_finite)


def keys(value, names, detail):
    need(type(value) is dict and set(value) == set(names.split()), detail)


def raise_changed(name):
    raise ValueError("historical bytes or scope changed: "+name)


def read(path, maxsize=MAX_DOCUMENT, expected=None):
    fd = os.open(path, os.O_RDONLY | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= maxsize, "unexpected input file type or size")
        raw = f.read(maxsize+1)
    need(len(raw)==st.st_size and not path.is_symlink(), "changed or symbolic input file")
    if expected is not None and (not pinstr(expected) or digest(raw) != expected):
        raise_changed(path.name)
    return raw


def ref(path, raw):
    return dict(path=path, bytes=len(raw), sha256=digest(raw))


def config(path):
    raw = read(path,8192)
    values = json_strict(raw)
    keys(values,"schema profile region source_sha256 bbox_e7 parcel_budget pdx","invalid region config shape")
    need(values["schema"] == "omega006-lab-region-config-v1" and values["profile"] in (FROZEN,STRAIGHT)
         and pinstr(values["source_sha256"]), "007 uses only validated 006 offline profiles")
    return values


def previous_root(repo):
    return repo/ROOT/PREDECESSOR


def frozen_scope(repo):
    """Check physical bytes in every pinned historical manifest, not branch state."""
    refs = {}
    total = 0
    for subtree,(expected,count) in sorted(FREEZE.items()):
        dirpath = repo/ROOT/subtree
        raw = read(dirpath/"SHA256-MANIFEST.json", expected=expected)
        d = json_strict(raw)
        need(d["release"] == OPEN and type(d["files"]) is dict and len(d["files"]) == count
             and all(d[k] is False for k in ("native_session_confirmed","native_acceptance_confirmed") if k in d),
             "historical artifact scope")
        chosen = {}
        for name,row in sorted(d["files"].items()):
            keys(row,"bytes sha256","unexpected historical file digest")
            need(type(name) is str and NAME_RE.fullmatch(name) is not None and name not in (".","..")
                 and type(row["bytes"]) is int and 0 < row["bytes"] <= 10*2**20 and pinstr(row["sha256"]),
                 "unexpected historical member")
            frozen = read(dirpath/name, row["bytes"], row["sha256"])
            need(len(frozen)==row["bytes"], "changed historical member size")
            chosen[name] = row["sha256"]
        refs[subtree] = dict(checked_contents_sha256=digest(canon(chosen)), members=count, manifest_sha256=expected)
        total += count
    additional = {}
    for p,h in sorted(PRIOR_SINGLE.items()):
        read(repo/p,MAX_DOCUMENT,h)
        additional[p.as_posix()] = h
    old_validator_basis = json_strict(read(repo/"research/omega-armageddon/release/RESOURCE-MATRIX.json",
                                          expected=PRIOR_SINGLE[Path("research/omega-armageddon/release/RESOURCE-MATRIX.json")]))
    need(old_validator_basis["verification_basis"]["closure_input_zips"]["VALIDATOR_V2"] == VALIDATOR,
         "validator v2 provenance changed")
    old_gates = json_strict(read(previous_root(repo)/"ACCEPTANCE-GATES.json",expected=GATES))
    gates = old_gates["gates"]
    need(old_gates["release"]==OPEN and old_gates["iso_created"] is False and old_gates["confirmed_gates"]==0
         and [g["gate"] for g in gates] == list(range(1,16))
         and all(g["status"]=="pending_evidence" and g["supporting_capture"] is None for g in gates),
         "changed historical live gate baseline")
    return dict(schema=REFERENCE_SCHEMA, release=OPEN, base_commit=BASE, referenced_ancestor_commits=ANCESTORS,
                files_verified_from_pinned_prior_manifests=total, prior_manifests=refs, ancillary_pins=additional,
                graph_and_source_archive_replay_checked_separately=True,
                validator_v2=dict(recorded_archive_sha256=VALIDATOR, provenance_checked=True,
                                  archival_payload_not_loaded_here=True),
                prior_gates_sha256=GATES, prior_confirmed_gates=0,
                remote_main_pointer_asserted=False, live_state_asserted=False)


def cli_args(args, profile):
    out = ["--repo",str(args.repo.resolve()),"--config",str(args.config.resolve())]
    for f in ("mf002_zip","h26_zip","osm","pdx_rows"):
        p = getattr(args,f,None)
        if p is not None:
            out.extend(("--"+f.replace("_","-"),str(p.absolute())))
    if profile == FROZEN:
        need(args.mf002_zip is not None and args.h26_zip is not None and args.osm is None, "two exact graph archives required")
        out += [x for key,name in sorted(KNOWN.items())
                for x in ("--evidence",key+"="+str((previous_root(args.repo)/name).resolve()))]
    else:
        need(args.osm is not None and not any((args.mf002_zip,args.h26_zip,args.pdx_rows)), "OSM-only profile inputs required")
    return out


def invoke(repo, program, argv):
    need(program in ("map_factory_006.py","registry_readback.py"), "unsupported exact upstream program")
    active = previous_root(repo).resolve()
    env = {k:v for k,v in os.environ.items() if not k.startswith("PYTHON") or k=="PYTHONHASHSEED"}
    result = run([sys.executable,"-B","-s","-S",str(active/program),*argv],
                 cwd=active,env=env,capture_output=True,timeout=180,check=False)
    need(result.returncode==0, "pinned 006 replay/readback failed (exit %d); inspect its local transcript" % result.returncode)
    need(0<len(result.stdout)<=MAX_DOCUMENT, "wrong upstream receipt extent")
    return result.stdout


def needed_roles(profile, previous):
    n = previous["resource_inventory"]
    held = set(r for r in TARGETS if n[r]["state"] == "held_complete_binary_not_native")
    need(held == (LAB_ROLES if profile==FROZEN else {"MP0"}) and previous["held_binary_count"] == len(held),
         "wrong offline target-state roster")
    return held
