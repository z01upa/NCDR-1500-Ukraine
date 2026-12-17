"""Stage a single retained-road lab revision, never an operational city map."""
import argparse
from hashlib import sha256
import struct
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "release"))
from city_lab import digest, proven
from workbench import inventory

PINS = {
    "boundary": "10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8",
    "source": "b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52",
    "mp0": "baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688",
    "graph_receipt": "31d327718c14c502179082fce7efb117602bd8dc0cc022490484b7230bb10903",
}
GRAPH = "Roads.NON_DRIVABLE.mp0lab"
FEA = "Roads.NON_DRIVABLE.fealab"
CTY = "Place.NON_DRIVABLE.ctylogical"
PDX = "Places.NON_DRIVABLE.pdxlab"
POLICY = "22a6a9d3b78a8bce5cf05e46c630a0eb6a67c3e0d610e059722ef546444a353a"
POLICY_FILE = ROOT/"fea"/"KHARKIV-LAB-SCALES.json"
FRESH_CTY_SHA256 = "82be58307fa5a3a3591344a8a76401c8e241cffad3d5a75945aa53328c95a195"
RECEIPT = "CITY-TRANSACTION.json"
FILES = {GRAPH, FEA, CTY, PDX, RECEIPT}
BLOCKED = dict(
    RD="no reviewed exact physical rebind", CT="no fresh same-revision city index",
    CL="no fresh same-revision city index", RT="no fresh same-revision street index",
    RL="no fresh same-revision street index", S8="no verified house-number rows",
    IOF="no complete reviewed same-revision intersection plan",
    IL="no complete reviewed same-revision intersection plan",
    **{"ZONE.CFG":"not admitted or enabled"},
)


def valid_levels(n,fea):
    levels=fea.get("level_records")
    return (type(levels) is list and len(levels)==4 and levels[0]==n
            and all(type(v) is int and 0<v<=n for v in levels)
            and levels==sorted(levels,reverse=True)
            and fea.get("scale_policy_sha256")==POLICY
            and fea.get("nonroad_records_emitted")==0)


def check_pois(pins,proof,raw,cty):
    counts=proof.get("counts",{})
    groups=proof.get("groups",{})
    if (type(groups) is not dict or not groups or any(type(v) is not int or v<=0 for v in groups.values())
            or sum(groups.values())!=counts.get("admitted")
            or counts.get("admitted")!=proof.get("primary_rows")
            or proof.get("primary_rows")!=proof.get("secondary_rows")
            or proof.get("source_sha256")!=pins["source"] or proof.get("boundary_sha256")!=pins["boundary"]
            or proof.get("cty_sha256")!=cty or proof.get("pdx_sha256")!=sha256(raw).hexdigest()
            or proof.get("secondary_policy")!="ALL_PRIMARY_LAB_CONTROL"
            or proof.get("native_accepted") is not False or proof.get("release")!="NO_GO"):
        raise ValueError("POI bytes or edition not bound to reviewed city lab")
    return proof["pdx_sha256"]


def bindings(pins, crosswalk, fea, fea_digest, metric, ledger_digest):
    expected = dict(source=pins["source"], mp0=pins["mp0"], crosswalk=ledger_digest)
    if (crosswalk.get("schema") != "mp0-physical-crosswalk-v1" or
            crosswalk.get("source_sha256") != expected["source"] or
            crosswalk.get("mp0_sha256") != expected["mp0"] or
            crosswalk.get("release") != "NO_GO" or crosswalk.get("address_inference") is not False):
        raise ValueError("detached crosswalk is not bound to exact graph and source")
    n = crosswalk.get("logical_edges")
    if (type(n) is not int or n <= 0 or fea.get("keyed_road_paths") != n or
            not valid_levels(n,fea) or fea.get("fea_sha256") != fea_digest or
            fea.get("source_sha256") != expected["source"] or
            fea.get("mp0_sha256") != expected["mp0"] or fea.get("native_accepted") is not False or
            fea.get("all_geographic_roads") is not False or
            fea.get("display_or_scale_policy_confirmed") is not False):
        raise ValueError("FEA is not the byte-verified detached graph projection")
    p = crosswalk.get("physical_s5")
    if (type(p) is not int or p < n or metric.get("physical_copies") != p or
            metric.get("source_edges") != n or metric.get("inputs") != expected or
            metric.get("native_serialized") is not False or
            metric.get("native_units_verified") is not False or metric.get("release") != "NO_GO"):
        raise ValueError("source metrics are not bound to the exact physical S5 ledger")


def check_city_label(pins, proof, raw):
    got = sha256(raw).hexdigest()
    if (got != FRESH_CTY_SHA256 or len(raw) != 272 or raw[:8] != b"SIEMENS\0" or
            struct.unpack_from("<HII",raw,84) != (3,1,272) or
            raw[128:164].split(b"\0",1)[0] != b"KHARKIV" or
            proof.get("cty_sha256") != got or
            proof.get("cty_record_sha256") != sha256(raw[94:]).hexdigest() or
            proof.get("cty_ordinal") != 0 or proof.get("label") != "KHARKIV" or
            proof.get("source_sha256") != pins["source"] or
            proof.get("boundary_sha256") != pins["boundary"] or
            proof.get("mp0_sha256") != pins["mp0"] or
            proof.get("graph_receipt_sha256") != pins["graph_receipt"] or
            proof.get("release") != "NO_GO" or proof.get("native_accepted") is not False or
            proof.get("city_search_accepted") is not False):
        raise ValueError("fresh logical CTY is not bound to the exact detached graph")
    return got


def compile_once(inputs, out, *, rebuild_graph=None, extend=None):
    out.mkdir()
    with TemporaryDirectory(prefix="ncdr-private-city-") as tmp:
        tmp = Path(tmp)
        snapshot = {}
        for key, src in inputs.items():
            if src.is_symlink() or not src.is_file():
                raise ValueError("invalid input: "+key)
            path = tmp/key
            shutil.copyfile(src,path)
            if digest(path) != PINS[key]:
                raise ValueError("not the reviewed detached city revision: "+key)
            snapshot[key] = path
        source, boundary, mp0, receipt = (snapshot[k] for k in ("source","boundary","mp0","graph_receipt"))
        if rebuild_graph is not None:
            mp0, receipt = rebuild_graph(source, mp0, receipt, tmp)
            if digest(mp0) != PINS["mp0"] or digest(receipt) != PINS["graph_receipt"]:
                raise ValueError("primary graph rebuild does not match reviewed revision")
        ledger = tmp/"PRIVATE-CROSSWALK.json"
        cross = proven("mp0_crosswalk/mp0_crosswalk.py",source,mp0,receipt,"--local-ledger",ledger)
        ledger_sha = digest(ledger)
        expected_metric_pins = tmp/"metric-pins.json"
        expected_metric_pins.write_text(json.dumps(dict(source=PINS["source"],mp0=PINS["mp0"],crosswalk=ledger_sha)))
        metric = proven("transport_source/metric_ledger.py",source,mp0,ledger,expected_metric_pins)
        geometry = out/FEA
        if digest(POLICY_FILE)!=POLICY:
            raise ValueError("reviewed scale policy changed")
        fea = proven("fea/city_scales.py",source,mp0,receipt,POLICY_FILE,geometry,"--policy-sha256",POLICY)
        # city_scales calls the independent geometry reader before returning. The
        # complete compiler entry point and read-back run in both isolated builds.
        fea_sha = digest(geometry)
        bindings(PINS,cross,fea,fea_sha,metric,ledger_sha)
        cty_pins = tmp/"cty-pins.json"
        cty_pins.write_text(json.dumps({**{k:PINS[k] for k in ("source","boundary","mp0")},
                                       "receipt":PINS["graph_receipt"]}))
        cty_args = (source,boundary,mp0,receipt,cty_pins,out/CTY)
        cty = proven("address_factory/city_cty.py",*cty_args)
        if cty != proven("address_factory/city_cty.py",*cty_args,"--verify"):
            raise ValueError("CTY build and independent reread disagree")
        cty_sha = check_city_label(PINS,cty,(out/CTY).read_bytes())
        reviewed=tmp/"fresh-cty.json"
        reviewed.write_text(json.dumps(cty))
        poi_args=(source,boundary,out/CTY,reviewed,out/PDX)
        pdx=proven("pdx/civil.py",*poi_args)
        if pdx!=proven("pdx/civil.py",*poi_args,"--verify"):
            raise ValueError("POI build and independent reader disagree")
        pdx_sha=check_pois(PINS,pdx,(out/PDX).read_bytes(),cty_sha)
        shutil.copyfile(mp0,out/GRAPH)
        if digest(out/GRAPH) != PINS["mp0"]:
            raise ValueError("copied MP0 differs from verified graph")
        result = dict(schema="retained-road-city-lab-transaction-v2", release="NO_GO",
            source_pins=PINS, outputs={GRAPH:PINS["mp0"], FEA:fea_sha, CTY:cty_sha, PDX:pdx_sha},
            same_revision_for_admitted_components_only=True,
            city_complete=False, address_ready=False, native_accepted=False,
            active_configuration=False, drivable=False, blocked=BLOCKED,
            crosswalk=cross, geometry=fea, metrics=metric, cty=cty, pdx=pdx)
        if extend is not None:
            extend(source, mp0, ledger, tmp, out, result)
        (out/RECEIPT).write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    return result


def build(source,boundary,mp0,graph_receipt,out):
    inputs = dict(source=source,boundary=boundary,mp0=mp0,graph_receipt=graph_receipt)
    if out.is_symlink() or out.exists():
        raise FileExistsError(out)
    if {k:digest(v) for k,v in inputs.items()} != PINS:
        raise ValueError("not the reviewed detached city revision")
    with TemporaryDirectory(prefix="ncdr-city-rebuilds-") as tmp:
        a,b = (Path(tmp)/k for k in ("first","second"))
        first = compile_once(inputs,a)
        second = compile_once(inputs,b)
        hashes, dirs = inventory(a)
        if (first != second or (hashes,dirs) != inventory(b) or dirs or set(hashes) != FILES or
                {k:hashes[k] for k in FILES-{RECEIPT}} != first["outputs"]):
            raise ValueError("detached city transaction repeat-build or inventory mismatch")
        if {k:digest(v) for k,v in inputs.items()} != PINS:
            raise ValueError("primary inputs changed during isolated builds")
        out.mkdir()
        for k in (GRAPH,FEA,CTY,PDX,RECEIPT):  # Receipt last, fail closed if publication is interrupted.
            with (a/k).open("rb") as src, (out/k).open("xb") as dst:
                shutil.copyfileobj(src,dst)
    return first


def verify(source,boundary,mp0,graph_receipt,stored):
    expected_inventory = inventory(stored)
    if expected_inventory[1] or set(expected_inventory[0]) != FILES:
        raise ValueError("unexpected component in detached city transaction")
    with TemporaryDirectory() as tmp:
        target = Path(tmp)/"checked"
        report = build(source,boundary,mp0,graph_receipt,target)
        if expected_inventory != inventory(target) or expected_inventory != inventory(stored):
            raise ValueError("stored transaction differs from independently built revision")
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("build","verify"))
    for name in ("source","boundary","mp0","graph_receipt","output"):
        p.add_argument(name,type=Path)
    a=p.parse_args()
    print(json.dumps(globals()[a.command](a.source,a.boundary,a.mp0,a.graph_receipt,a.output),sort_keys=True,indent=2))
