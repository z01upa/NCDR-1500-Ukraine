"""Shared schema/types for the OMEGA 006 laboratory registry.

This module has no live-gate, vendor-edition, routing, media, or signing operation.
SHA-256 identifies expected local inputs and deterministic outputs only.
"""
from __future__ import annotations

from decimal import Decimal
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import io
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import stat
import sys
from xml.etree import ElementTree as ET
from zipfile import ZipFile


BASE = "8d6a884638d8426c2827a63d80ef1a1646106bfc"
ROOT = Path("research/omega-native-open-blocker-001")
CONFIG_SCHEMA = "omega006-lab-region-config-v1"
MANIFEST_SCHEMA = "omega006-lab-resource-registry-v1"
H26 = "mf005-held-h26-replay"
STRAIGHT = "osm-straight-mp0-detached"
REGION_H26 = "UA-KHARKIV-PISOCHYN"
LICENSE = "© OpenStreetMap contributors · ODbL 1.0 · https://www.openstreetmap.org/copyright"
ROLES = tuple(sorted("ABC AFF ASC CL CNY CT CTY FEA IL IOF MG1 MG2 MG3 MP0 PDX PTI PTP RD RL RT STT TYP ZONE.CFG".split()))
HELD = frozenset("CL CT CTY FEA MP0 RD RL RT".split())
MF002 = "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"
H26_ARCHIVE = "a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
H26_OSM = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
H26_CROSSWALK = "1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7"
MF002_CROSSWALK = "463a8f2d7713c3dcc02d99b97ab08c22c78786b79e3f979029498ded5556cee7"
MF002_MF = "da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad"
MF005_MF = "fd409d4a5461a7b7fdd0f6de5954bdaee353eefbd4cf23a4e4c81d3d32641055"
CANDIDATE = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
ORIGINAL_MP0 = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
CANDIDATE_FEA = "eecf41157a40f9e2d410ba57b5536fbf913c31feaa1f75dd2234fd52db9710f8"
LINEAGE = "ddc59a1ba63f0ae949e542567f1866fb32e7d113fcacaa1f8df24869520b739d"
SCALES = (50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000, 200000, 500000)
FEA_COUNTS = (4, 3, 2, 4)
MAX_OUTPUT = 20 * 2**20
MANIFEST = "LAB-RESOURCE-REGISTRY.json"
# These are offline auditable joins, never claims about the stock boot order.
JOINS = {
    "MP0": {"RD": "S7.RD_ordinal"},
    "FEA": {"MP0": "L0.geometry_multiset"},
    "CL": {"CTY": "city.ordinal_and_label", "RT": "per_city.root_offset"},
    "CT": {"CL": "city.trie_candidate_ranges"},
    "RL": {"RD": "street.ordinal_label_city"},
    "RT": {"RL": "street.trie_candidate_ranges"},
    "RD": {"CTY": "city.ordinal"},
    "PDX": {"MP0": "attachment.graph_scope", "CTY": "attachment.city_record_scope"},
}
FLAGS = {
    "release": "NO_GO", "blocker_001": "OPEN", "drivable": False, "installable": False,
    "iso_created": False, "firmware_modified": False, "native_acceptance_observed": False,
    "authored_edition_token_emitted": False, "offline_evidence_never_closes_native_gates": True,
}
EVIDENCE_PINS = {
    "FEA-VECTOR-NATIVE.json": "af417fbd59def7deb5a7108692a8fc9e6676164e24e7c8b25bcbba8a7ad1167f",
    "FEA-AUTHOR-PAIRED-VECTORS.json": "412f3bb2112db6f638ebc147ffb37aa98f16aef6d7b5c4f5998c21f45c578053",
    "PDX-PRIMARY-CORPUS.json": "edbe92b1d81d86fa2b7148261710a326208b90e68fe40427c0e29592e625e7e2",
}
HELPERS = {
    "omega_absolute_005/mp0_full_candidate.py": "ba25ae1fd1ffcca21d65e5d9352c8e9fa3042c957b8d3893443f6fc26ab7d026",
    "omega_absolute_005/pdx_primary_mf5.py": "d3f6f36e4c8fa626ba68b26645adc8295723ef02ad304f06a69284477288a127",
    "map_factory_002/osm_metric_compile.py": "2d95b80bebf85104b53de9e515a7e792478a91425e47561aff68f3fd8aa781a6",
    "map_factory_002/osm_metric_readback.py": "c366104da6a89f33528651ccfee2857dd3814f2ae09235559b1844dbc17145b1",
    "map_factory_002/h26_metric_readback.py": "af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d",
    "h22_process/independent_search.py": "2b0d9cf5f4191bc700b7317bb36cd5bd2334f0f2367792c3922d25da0dcece5b",
}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(blob):
    return sha256(blob).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def pretty(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("ascii")


def strict(raw):
    def unique(items):
        out = dict(items)
        need(len(out) == len(items), "duplicate JSON field")
        return out

    def no_constant(token):
        raise ValueError("non-finite JSON value: " + token)

    return json.loads(raw, object_pairs_hook=unique, parse_constant=no_constant)


def hexpin(s):
    return type(s) is str and re.fullmatch(r"[0-9a-f]{64}", s) is not None


def keys(doc, expected, what):
    need(type(doc) is dict and set(doc) == set(expected.split()), "unexpected schema or fields: " + what)


def ordinary(path: Path, cap: int, pin=None):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= cap, "invalid type or size: " + path.name)
        raw = f.read(cap + 1)
    need(not path.is_symlink() and len(raw) == st.st_size, "symlink or changing input: " + path.name)
    if pin is not None:
        need(hexpin(pin) and digest(raw) == pin, "SHA-256 differs: " + path.name)
    return raw


def safe_zip(raw):
    zipped = ZipFile(io.BytesIO(raw))
    names = zipped.namelist()
    need(len(names) == len(set(names)), "duplicate archive member")
    return zipped


def member(zipped, name, cap, pin, length=None):
    i = zipped.getinfo(name)
    need(not i.is_dir() and not i.flag_bits & 1 and 0 < i.file_size <= cap, "unbounded, encrypted or non-file ZIP member")
    with zipped.open(i) as fh:
        raw = fh.read(i.file_size + 1)
    need(len(raw) == i.file_size and (length is None or len(raw) == length) and digest(raw) == pin,
         "wrong pinned archive member: " + name)
    return raw


STRAIGHT_SUPPORT = {
    "osm_lab.py":"b8cd718206bf5302208c42bf928687588f28120681f1895406632480d69618ee",
    "prometheus_geometry.py":"8a943c129da4cba00774b4fd5191420b57943fc15b2f1b9640d754d000fd794b",
    "ncdr_mac/parcel_plan.py":"ec72e7dc695e3135a1f615925d7239b573a62793a0e5ddc2672a33b36d249548",
    "tools/NCDR223_PARCEL_TREE_BUILDER.py":"59ed2bb702eecc4eddbfa9faca868b07ab2b781601b539878a5d6df52fa7eb83",
    "tools/NCDR223_PARCEL_TREE_VALIDATOR.py":"a15f78ed84e07004fb8e1307cedda370cba5d70626a1430da07c3a200bfbe1f9",
    "tools/NCDR224_INDEPENDENT_VERIFIER.py":"773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c",
    "tools/NCDR224_NATIVE_PARCEL_WRITER.py":"7d13e8d26f0249485db571022c2ba9d4f6b99d454d1b4e9a652db21b9e8341c1",
    "tools/ncdr231_link/NATIVE_INTERPARCEL_LINKER.py":"f42132b7ead40e5e9b9da0ca511ab145432c35226846823320f84c52e2183daa",
    "tools/ncdr231_link/NCDR231_LINK_VERIFY.py":"79a4edc35de8364046fde1f1560cf6cac9c7e3165adf8f2c6768a28c295226d4",
    "tools/ncdr231_partition/SPATIAL_PARTITIONER.py":"f3eb734f923fedc75e5082d43139aef388b45f292c47dd39847fec8ded4732b9",
}


def check_straight_support(repo):
    for relative, pin in STRAIGHT_SUPPORT.items():
        ordinary(repo/"research/omega-armageddon/factory"/relative, 256*1024, pin)
    return digest(canonical(STRAIGHT_SUPPORT))


def get_helper(repo: Path, name):
    # Frozen source allow-list, verify bytes before execution; no config-selected code.
    path = repo / ROOT / name
    raw = ordinary(path, 256*1024, HELPERS[name])
    safe_name = "mf6_pinned_" + path.stem
    result = module_from_spec(spec_from_file_location(safe_name, path))
    prior = sys.modules.get(safe_name)
    sys.modules[safe_name] = result
    try:
        exec(compile(raw, str(path), "exec"), result.__dict__)
    finally:
        if prior is None:
            del sys.modules[safe_name]
        else:
            sys.modules[safe_name] = prior
    return result


def decimal_bbox(box):
    return [format(Decimal(v) / 10_000_000, ".7f") for v in box]


def bbox_valid(box):
    return (type(box) is list and len(box) == 4 and all(type(x) is int for x in box)
            and -1_800_000_000 <= box[0] < box[2] <= 1_800_000_000
            and -900_000_000 <= box[1] < box[3] <= 900_000_000)


def load_config(path):
    cfg = strict(ordinary(path, 8192))
    keys(cfg, "schema profile region source_sha256 bbox_e7 parcel_budget pdx", "region config")
    need(cfg["schema"] == CONFIG_SCHEMA and cfg["profile"] in (H26, STRAIGHT), "unsupported offline profile")
    need(type(cfg["region"]) is str and re.fullmatch(r"[A-Z][A-Z0-9_-]{1,63}", cfg["region"]),
         "invalid opaque lab region identifier")
    need(hexpin(cfg["source_sha256"]), "exact OSM source pin required")
    if cfg["profile"] == H26:
        need(cfg["region"] == REGION_H26 and cfg["source_sha256"] == H26_OSM and
             cfg["bbox_e7"] is None and cfg["parcel_budget"] is None,
             "pinned H26 union is not configurable, cropped, or replaceable")
        if cfg["pdx"] is not None:
            keys(cfg["pdx"], "mode reviewed_rows_sha256", "detached PDX input")
            need(type(cfg["pdx"]["mode"]) is int and cfg["pdx"]["mode"] in (1, 2)
                 and hexpin(cfg["pdx"]["reviewed_rows_sha256"]), "invalid PDX plan/pin")
    else:
        need(bbox_valid(cfg["bbox_e7"]) and type(cfg["parcel_budget"]) is int
             and 256 <= cfg["parcel_budget"] <= 65535 and cfg["pdx"] is None,
             "straight lab profile needs exact region/budget and has no PDX")
    return cfg


def scaled_e7(value):
    d = Decimal(value)
    need(d.is_finite() and d.as_tuple().exponent >= -7, "OSM coordinate is not finite e7")
    whole = d * 10_000_000
    need(whole == whole.to_integral_value(), "OSM coordinate cannot be represented at e7")
    return int(whole)


def osm_intake(raw, expected_sha, *, source_ledger=None):
    """Stream metadata only. OSM bbox describes available vertices, not coverage."""
    need(digest(raw) == expected_sha, "wrong pinned OSM XML")
    need(raw.startswith(b"<?xml") and b"\0" not in raw and b"<!DOCTYPE" not in raw.upper()
         and b"<!ENTITY" not in raw.upper(), "unexpected XML encoding or entity declaration")
    counts = dict(node=0, way=0, relation=0)
    inputs = {k: set() for k in counts}
    box = [1_800_000_000, 900_000_000, -1_800_000_000, -900_000_000]
    roads, positions, pending = defaultdict(dict), {}, set()
    proof = {}
    if source_ledger is not None:
        for way, index, u, v, *rest in source_ledger:
            need(index not in roads[way], "repeated selected OSM occurrence")
            roads[way][index] = (u,v)
            pending.update((u,v))
    matched = 0
    depth, root, declared = 0, None, None
    for event, el in ET.iterparse(io.BytesIO(raw), ("start", "end")):
        if event == "start":
            depth += 1
            if depth == 1:
                root = el
                need(el.tag == "osm" and el.get("version") == "0.6", "expected complete OSM XML 0.6")
            continue
        if depth == 2:
            if el.tag in counts:
                i = int(el.attrib["id"])
                need(i > 0 and i not in inputs[el.tag], "invalid or repeated source object identity")
                inputs[el.tag].add(i)
                counts[el.tag] += 1
                if el.tag == "node":
                    x, y = [scaled_e7(el.attrib[q]) for q in ("lon", "lat")]
                    need(abs(x) <= 1_800_000_000 and abs(y) <= 900_000_000, "out-of-range OSM coordinate")
                    box = [min(box[0], x), min(box[1], y), max(box[2], x), max(box[3], y)]
                    if i in pending:
                        def to_e5(v):
                            q, tail = divmod(v,100)
                            return q + int(tail > 50 or tail == 50 and q % 2 != 0)
                        positions[i] = (to_e5(x),to_e5(y))
                elif el.tag == "way" and i in roads:
                    refs = tuple(int(n.attrib["ref"]) for n in el.findall("nd"))
                    need(int(el.attrib["version"]) > 0 and len(refs) >= 2, "unversioned selected OSM way")
                    for ix, ends in roads.pop(i).items():
                        need(0 <= ix < len(refs)-1 and refs[ix:ix+2] == ends,
                             "selected graph occurrence does not match OSM source order")
                        matched += 1
            elif el.tag == "bounds":
                need(declared is None, "duplicate source bbox descriptor")
                declared = [scaled_e7(el.attrib[k]) for k in ("minlon", "minlat", "maxlon", "maxlat")]
                need(bbox_valid(declared), "invalid source bbox descriptor")
            else:
                raise ValueError("unreviewed OSM XML top-level feature (including incomplete responses)")
            el.clear()
            root.clear()
        depth -= 1
    need(counts["node"] >= 2 and counts["way"] >= 1 and depth == 0, "empty or incomplete source")
    if source_ledger is not None:
        need(not roads and positions.keys() == pending and matched == len(source_ledger),
             "incomplete graph-source provenance")
        proof = dict(osm_occurrences_joined=matched, osm_source_heads_joined=len(positions),
                     quantized_source_heads_sha256=digest(canonical([[k,*v] for k,v in sorted(positions.items())])))
    return {"sha256": expected_sha, "bytes": len(raw), "type": "osm_xml_0.6", "license_notice": LICENSE,
            "source_node_envelope_e7_not_coverage": box, "declared_bounds_e7_not_coverage": declared,
            "object_counts": counts, **proof}


def reference(role, sha, context):
    return "obs-" + digest(canonical([MANIFEST_SCHEMA, context, role, sha]))


def receipt_ref(path, raw):
    return dict(file=path, bytes=len(raw), sha256=digest(raw))


def filenames(role):
    need(role in ROLES, "unrecognized resource role")
    return "held/" + role + ".NON_DRIVABLE.lab"
