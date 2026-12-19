#!/usr/bin/env python3
"""OMEGA 008 bounded source + chunked witnesses for an offline geometry-only MP0."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

BASE = "547ae45cc486e1aa4175e2dacd371287b5d22064"
V6 = Path("research/omega-native-open-blocker-001/omega_absolute_006")
SCHEMA = "omega008-large-mp0-non-drivable-v1"
PIN_V6 = {
    "registry_contract.py": "24c0a68598f26e375589cdf010a3a793afb88661a270b6563177db13cc712d1b",
    "map_factory_006.py": "ef7b1ad3aa6172cae8d6153a757c462af3efa4bc09356e5e1b9cca5a1a8418ad",
    "detached_receipts.py": "2f79a27727ec17d0a780b4251fcd9a551fc6615f193235a21e05fe461a256ac7",
}
INPUT_MAX = 40 * 2**20
ARTIFACT_MAX = 20 * 2**20
CENSUS_MAX = 300_000
ROWS_PER_CHUNK = 4096
MP0 = "resource/MP0.NON_DRIVABLE.mp0lab"
RECEIPT = "METRIC-WITNESS.json"
MANIFEST = "CAPSULE.json"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def context(repo):
    from hashlib import sha256
    head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    need(head == BASE, "explicitly check out OMEGA 007")
    directory = repo / V6
    for name, pin in PIN_V6.items():
        path = directory / name
        need(path.stat().st_size <= 256 * 1024 and sha256(path.read_bytes()).hexdigest() == pin,
             "modified OMEGA 006 module: " + name)
    sys.path.insert(0, str(directory))
    try:
        import registry_contract as c
        import map_factory_006 as io
        need(Path(c.__file__).resolve() == (directory / "registry_contract.py").resolve()
             and Path(io.__file__).resolve() == (directory / "map_factory_006.py").resolve(),
             "foreign loaded support module")
    finally:
        sys.path.pop(0)
    return c, io


def load(c, config, source):
    cfg = c.load_config(config)
    need(cfg["profile"] == c.STRAIGHT, "only detached geometry")
    raw = c.ordinary(source, INPUT_MAX, cfg["source_sha256"])
    need(raw.startswith(b"<?xml") and b"\0" not in raw and b"<!DOCTYPE" not in raw.upper()
         and b"<!ENTITY" not in raw.upper(), "invalid plain OSM")
    source_census = c.osm_intake(raw, cfg["source_sha256"])
    need(source_census["object_counts"]["relation"] == 0, "profile is relation-stripped geometry, not routing authority")
    return cfg, raw, source_census


def chunk(records, c):
    need(0 < len(records) <= CENSUS_MAX, "physical witness census exceeds bounded profile")
    rows = {f"private/rows-{i // ROWS_PER_CHUNK:03d}.json":
            c.canonical(records[i:i + ROWS_PER_CHUNK]) + b"\n"
            for i in range(0, len(records), ROWS_PER_CHUNK)}
    need(all(0 < len(b) < ARTIFACT_MAX for b in rows.values()), "witness exceeds artifact cap")
    return rows


def ident(c, blob):
    return dict(bytes=len(blob), sha256=c.digest(blob))


def verify_corpus(repo, cfg, raw, mp0, receipt, c):
    import independent_topology_008 as topology
    need(receipt["schema"] == "osm-metric-mp0-disabled-v1" and receipt["release"] == "NO_GO" and
         all(receipt[k] is False for k in ("native_accepted","drivable","installable","addresses_encoded","h26_used")) and
         all(receipt[k] is True for k in ("no_s10","only_s5_length_words_changed_in_decoded_parcels","header_preserved")) and
         receipt["requested_parcel_budget"] == cfg["parcel_budget"],
         "invalid disabled metric witness")
    reader = c.get_helper(repo, "map_factory_002/osm_metric_readback.py")
    physical = reader.verify(raw, mp0, receipt)
    graph = topology.audit(raw, cfg["bbox_e7"], receipt)
    return {"physical":physical, "graph":graph}


def build(repo, config, source, output):
    c, io = context(repo)
    cfg, raw, metadata = load(c, config, source)
    support = c.check_straight_support(repo)
    compiler = c.get_helper(repo, "map_factory_002/osm_metric_compile.py")
    mp0, receipt = compiler.compile_osm(raw, c.decimal_bbox(cfg["bbox_e7"]), budget=cfg["parcel_budget"])
    proof = verify_corpus(repo, cfg, raw, mp0, receipt, c)
    witness = {k:v for k,v in receipt.items() if k != "records"}
    shards = chunk(receipt["records"], c)
    payload = {MP0:mp0, RECEIPT:c.pretty(witness), **shards}
    need(io.c.MAX_OUTPUT == ARTIFACT_MAX, "prior output cap changed")
    capsule = {"schema":SCHEMA, "base":BASE, "config":cfg, "flags":dict(c.FLAGS),
               "source":metadata, "source_bytes":len(raw), "compiler_support_sha256":support,
               "proof":proof, "artifacts":{k:ident(c,v) for k,v in sorted(payload.items())}}
    out = c.pretty(capsule)
    io.write(output, {MANIFEST:out, **payload})
    return {"capsule_sha256":c.digest(out), **proof}


def read_one(repo, c, cfg, raw, metadata, output):
    need(output.name.endswith(".NON_DRIVABLE") and output.is_dir() and not output.is_symlink(),
         "not a non-drivable capsule directory")
    manifest = c.ordinary(output/MANIFEST, 64*1024)
    v = c.strict(manifest)
    need(set(v) == {"schema","base","config","flags","source","source_bytes","compiler_support_sha256","proof","artifacts"} and
         (v["schema"],v["base"],v["config"],v["flags"],v["source"],v["source_bytes"],v["compiler_support_sha256"]) ==
         (SCHEMA,BASE,cfg,c.FLAGS,metadata,len(raw),c.check_straight_support(repo)), "invalid capsule binding")
    rows = v["artifacts"]
    need(type(rows) is dict and {MP0,RECEIPT} <= rows.keys(), "missing wire artifact")
    paths = [p.relative_to(output).as_posix() for p in output.rglob("*") if not p.is_dir()]
    directories = {p.relative_to(output).as_posix() for p in output.rglob("*") if p.is_dir()}
    need(not any(p.is_symlink() for p in output.rglob("*")) and set(paths) == {MANIFEST,*rows} and
         directories == {"private","resource"}, "extraneous paths or symlinks")
    names = sorted(set(rows) - {MP0, RECEIPT})
    need(0 < len(names) <= (CENSUS_MAX+ROWS_PER_CHUNK-1)//ROWS_PER_CHUNK and
         all(n == f"private/rows-{i:03d}.json" for i,n in enumerate(names)), "invalid sharding inventory")
    def part(n):
        blob = c.ordinary(output/n, ARTIFACT_MAX)
        need(rows[n] == ident(c,blob), "changed stored artifact: " + n)
        return blob
    mp0 = part(MP0)
    r = c.strict(part(RECEIPT))
    need("records" not in r and len(names) == (r["record_count"]+ROWS_PER_CHUNK-1)//ROWS_PER_CHUNK,
         "invalid sharding census")
    r["records"]=[]
    for i,n in enumerate(names):
        b=part(n)
        shard=c.strict(b)
        need(type(shard) is list and len(shard) == min(ROWS_PER_CHUNK,r["record_count"]-i*ROWS_PER_CHUNK),
             "invalid witness chunk size")
        need(b == c.canonical(shard)+b"\n", "noncanonical witness chunk")
        r["records"].extend(shard)
    need(len(r["records"]) == r["record_count"] <= CENSUS_MAX and
         all((a["parcel"],a["s5"]) < (b["parcel"],b["s5"]) for a,b in zip(r["records"],r["records"][1:])),
         "invalid physical witness ordering")
    proof=verify_corpus(repo,cfg,raw,mp0,r,c)
    need(v["proof"] == proof, "claimed audit differs from independent readback")
    return manifest, proof, len(names), len(mp0)


def verify(repo, config, source, output, second):
    c, _ = context(repo)
    cfg, raw, metadata = load(c, config, source)
    need(output.resolve() != second.resolve(), "distinct clean build directories required")
    a = read_one(repo,c,cfg,raw,metadata,output)
    b = read_one(repo,c,cfg,raw,metadata,second)
    need(a == b, "clean builds differ")
    for name in sorted(c.strict(a[0])["artifacts"]):
        with (output/name).open("rb") as lhs,(second/name).open("rb") as rhs:
            while True:
                block=lhs.read(1<<20)
                need(block == rhs.read(1<<20), "clean build bytes differ: " + name)
                if not block:
                    break
    return {"capsule_sha256":c.digest(a[0]), "byte_identical_clean_capsules":True, "row_shards":a[2],
            "mp0_bytes":a[3], "source_bytes":len(raw), **a[1]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("build","verify"))
    for arg in ("repo","config","osm","output","second"):
        p.add_argument("--"+arg,type=Path,required=arg!="second")
    a=p.parse_args()
    try:
        need((a.second is None)==(a.action=="build"), "--second belongs to verify only")
        result=(build(a.repo,a.config,a.osm,a.output) if a.action=="build" else
                verify(a.repo,a.config,a.osm,a.output,a.second))
        print(json.dumps(result,indent=2,sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError) as e:
        p.exit(2,f"BLOCKED: {e}\n")


if __name__=="__main__":
    main()
