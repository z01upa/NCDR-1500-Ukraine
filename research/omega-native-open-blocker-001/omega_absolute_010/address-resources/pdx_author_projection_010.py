"""Compile H26's named OSM point candidates against exact source-node incidence.

This is a private row-preparation stage, not a PDX file, automotive access
claim, or city/POI inference. Coordinate-nearest and selector defaults are absent.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from decimal import Decimal
import hashlib
import os
from pathlib import Path
import re
import stat
from struct import pack, unpack_from
from xml.etree import ElementTree as ET
from zipfile import ZipFile

from pdx_pack_010 import BASE, SPECS, helper, json, json_bytes, need, sha

H26 = "a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
SOURCE = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
CHAIN = "1290522d49e49c26b34a76b3e8e0d7bd347c3d6164028024ced9e8b50d9749e2"
GRAPH = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
MP0_READER = (
    "omega_absolute_005/mp0_full_readback.py",
    "789cb372498d32c882e79f2c397754ef1838afc3286350e1f1ac6d76a191fab0",
)
# Host source-candidate families; no OSM-to-Siemens class table claimed.
FAMILIES = frozenset(("amenity", "shop", "tourism", "leisure", "public_transport"))
OUT_SUFFIX = ".NON_DRIVABLE.pdx-source"
DECK = "POINT-CANDIDATES.private.jsonl"
CITY = "EXACT-INCIDENCE-CITY-INDEX.private.json"
RECEIPT = "PDX-AUTHOR-PROJECTION-010.json"
SHARD = re.compile(r"private/S5-KEYS-[0-9]{3}\.NON_DRIVABLE\.jsonl")


def canonical(x):
    return json.dumps(x, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")


def regular(path, cap):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= cap, "invalid source member extent/type")
        data = f.read(cap + 1)
        need(len(data) == st.st_size, "source member extent changed")
        return data


def pin(data, expected):
    need(sha(data) == expected, "unexpected frozen member SHA-256")
    return data


def json_strict(data):
    def pairs(items):
        d = dict(items)
        need(len(d) == len(items), "duplicate source JSON property")
        return d
    return json.loads(data, object_pairs_hook=pairs)


def parse_xml(data):
    points, roads, totals = {}, {}, Counter()
    events = ET.iterparse(data, events=("start", "end"))
    _, root = next(events)
    need(root.tag == "osm" and root.get("version") == "0.6", "not pinned OSM XML shape")
    for event, e in events:
        if event != "end" or e.tag not in ("node", "way", "relation"):
            continue
        pairs = [(t.get("k"), t.get("v")) for t in e.findall("tag")]
        tags = dict(pairs)
        need(len(tags) == len(pairs), "duplicate source tag")
        categories = [(k, tags[k]) for k in sorted(FAMILIES & tags.keys()) if tags[k]]
        named = tags.get("name", "")
        if e.tag == "node":
            totals["source_nodes"] += 1
            if named and categories:
                key, version = int(e.get("id")), int(e.get("version"))
                x, y = (Decimal(e.get(k)) for k in ("lon", "lat"))
                need(key > 0 and version > 0 and key not in points and
                     x.is_finite() and y.is_finite() and -180 <= x <= 180 and -90 <= y <= 90,
                     "invalid point source identity")
                xy = [round(x * 100_000), round(y * 100_000)]
                points[key] = {
                    "osm_node": key, "osm_version": version, "osm_display_name": named,
                    "osm_candidate_classes": categories, "author_lattice_point_xy": xy,
                }
        elif e.tag == "way":
            totals["source_ways"] += 1
            totals["named_way_candidates_no_point_generated"] += bool(named and categories)
            if named and "highway" in tags:
                key, version = int(e.get("id")), int(e.get("version"))
                need(key > 0 and version > 0 and key not in roads, "invalid named source road identity")
                roads[key] = version, tuple(int(n.get("ref")) for n in e.findall("nd"))
        else:
            totals["source_relations"] += 1
            totals["named_relation_candidates_no_point_generated"] += bool(named and categories)
        root.clear()
    need(points and roads, "empty pinned point or road scope")
    return points, roads, totals


def read_sources(archive):
    fd = os.open(archive, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_size == 18_791_506 and
             hashlib.file_digest(f, "sha256").hexdigest() == H26, "not exact H26 source archive")
        f.seek(0)
        with ZipFile(f) as z:
            wanted = z.getinfo("DUAL-SOURCE.osm")
            need(wanted.file_size == 91_132_112, "wrong H26 XML extent")
            with z.open(wanted) as inner:
                need(hashlib.file_digest(inner, "sha256").hexdigest() == SOURCE, "wrong H26 XML SHA-256")
            with z.open(wanted) as inner:
                return parse_xml(inner)


def capsule_inputs(directory):
    nested = directory / "resource-chain.NON_DRIVABLE"
    if nested.exists():
        directory = nested
    need(directory.is_dir() and not directory.is_symlink() and
         all((directory / p).is_dir() and not (directory / p).is_symlink() for p in ("held", "private")),
         "expected exact 009 H26 resource-chain, not alternate graph")
    manifest = json_strict(pin(regular(directory / "RESOURCE-CHAIN-009.json", 64 * 1024), CHAIN))
    need(manifest["graph_mp0_sha256"] == GRAPH and manifest["source_osm_sha256"] == SOURCE and
         manifest["native_system_initiated"] is False and manifest["held_roles"] == 8 and
         manifest["release"] == "NO_GO", "graph or approval is not the immutable 009 hold scope")
    held = {}
    for r in ("CTY", "RD", "MP0"):
        a = manifest["roles"][r]["artifact"]
        need(a["path"] == f"held/{r}.NON_DRIVABLE.lab", "unexpected input path")
        held[r] = pin(regular(directory / a["path"], a["bytes"]), a["sha256"])
        need(len(held[r]) == a["bytes"], "short held resource")
    need(sha(held["MP0"]) == GRAPH, "graph SHA mismatch even if physical keys look unchanged")
    return directory, manifest, held


def decode_pinned_mp0(repo, held):
    # Reuse the writer-independent, SHA-pinned 005 physical reader; no
    # dependence on the producer of the 009 private key shards for wire inputs.
    mod = helper(repo, "mp0_readback", pins={**SPECS, "mp0_readback": MP0_READER})
    return mod.parse_wire(held)[0]


def verify_ordinal(rd, city, roads, ncty):
    need(type(rd) is int and 0 <= rd < len(roads) and
         type(city) is int and 0 <= city < ncty and roads[rd] == city, "S7/RD/CTY mismatch")


def physical_points(parcels, p, k):
    parcel = parcels[p]
    need(0 <= k < len(parcel.edge), "invalid physical S5 ordinal")
    _, _, ends, _ = parcel.edge[k]
    return [list((parcel.foreign if remote else parcel.position)[ord_]) for remote, ord_ in ends]


def stream_incident(points, roads, parcels, rd_owner, city_count, directory, manifest):
    """Join on exact shared IDs, then independently check actual S5 geometry/S7 bytes."""
    output = defaultdict(list)
    stats = Counter()
    census = hashlib.sha256()
    previous = None
    scope = manifest["source_and_physical_s5_scope"]
    shards = scope["private_shards"]
    need(len(shards) == 28, "not the exact complete private graph crosswalk")
    for q, ref in enumerate(shards):
        name = ref["path"]
        need(SHARD.fullmatch(name) and name == f"private/S5-KEYS-{q:03d}.NON_DRIVABLE.jsonl",
             "private shard directory mismatch")
        data = pin(regular(directory / name, ref["bytes"]), ref["sha256"])
        need(len(data) == ref["bytes"], "private shard extent")
        census.update(data)
        raw_rows = data.splitlines()
        need(len(raw_rows) == ref["rows"], "private shard row count")
        for raw in raw_rows:
            row = json_strict(raw)
            ident = tuple(row["source"])
            w, v, i, a, b = ident
            need(previous is None or previous < ident, "source graph order/duplicate")
            previous = ident
            stats["checked_graph_occurrences"] += 1
            participants = {n for n in (a, b) if n in points}
            if not participants:
                continue
            stats["source_incident_occurrences"] += 1
            slots = row["copies"]
            need(len(slots) in (1, 2), "missing graph copy set")
            for n in participants:
                stats["direct_source_incident_rows"] += 1
            typed = [rd is not None for _, _, _, rd, _ in slots]
            need(all(typed) or not any(typed), "reciprocal S7 differs")
            if not any(typed):
                continue
            want = roads.get(w)
            need(want and want[0] == v and want[1][i:i+2] == (a,b) and a != b,
                 "S7 occurrence is not the same named versioned OSM way")
            for p, k, s5_len, rd, city in slots:
                need(0 <= p < len(parcels) and 0 <= k < len(parcels[p].edge) and
                     parcels[p].edge[k][3] == s5_len and parcels[p].street.get(k) == rd,
                     "physical S5/S7 and candidate ledger disagree")
                verify_ordinal(rd, city, rd_owner, city_count)
                xy = physical_points(parcels, p, k)
                compare = xy if a < b else xy[::-1]
                need(sha(canonical(compare)) == row["ordered_xy_sha256"], "physical occurrence geometry drift")
                for n in sorted(participants):
                    need(points[n]["author_lattice_point_xy"] == compare[int(n == b)],
                         "same OSM ID, incompatible physical position")
                    output[n].append({
                        "way_occurrence": ident,
                        "rd_ordinal": rd,
                        "edge_cty_ordinal": city,
                        "physical_s5": [p, k],
                        "pdx_projectable_s5_be32_hex": pack(">I", p << 12 | k).hex(),
                        "endpoint_in_source_order": int(n == b),
                    })
                    stats["exact_fragments"] += 1
    need(stats["checked_graph_occurrences"] == 114653 and
         census.hexdigest() == scope["canonical_rows_sha256"], "complete occurrence sequence mismatch")
    return output, stats


def assemble(points, candidates):
    """Actual private deck and exact-incidence city index; no resource header."""
    city = defaultdict(list)
    rows = []
    counts = Counter()
    classes = Counter()
    for n, row in sorted(points.items()):
        hits = candidates.get(n, [])
        keys = {(h["edge_cty_ordinal"], h["rd_ordinal"]) for h in hits}
        need(len({tuple(h["physical_s5"]) for h in hits}) == len(hits), "duplicate physical PDX candidate")
        status = "multiple_edge_street_domains" if len(keys) > 1 else (
            "one_edge_street_domain" if keys else "no_exact_named_road_node"
        )
        item = dict(row, incidence_status=status, s5_candidates=hits)
        for c in sorted({c for c, _ in keys}):
            city[str(c)].append(len(rows))
        counts[status] += 1
        counts["reciprocal_or_multiple_physical_candidates"] += len(hits) > 1
        if hits:
            classes.update(k for k, _ in row["osm_candidate_classes"])
        rows.append(canonical(item) + b"\n")
    counts["named_point_rows"] = len(rows)
    counts["named_points_with_exact_s7_links"] = sum(bool(x) for x in candidates.values())
    counts["points_with_one_physical_s5_candidate"] = sum(len(x) == 1 for x in candidates.values())
    return {DECK: b"".join(rows), CITY: json_bytes(dict(city))}, dict(counts), dict(classes)


def readback_members(files):
    """Read the actual two compiled private deck files independently of writer object order."""
    rows = files[DECK].splitlines()
    expected = defaultdict(list)
    previous = 0
    count = 0
    for q, line in enumerate(rows):
        value = json_strict(line)
        n = value["osm_node"]
        need(type(n) is int and n > previous, "deck source IDs not sorted and unique")
        previous = n
        c = value["s5_candidates"]
        for hit in c:
            p, k = hit["physical_s5"]
            num = int.from_bytes(bytes.fromhex(hit["pdx_projectable_s5_be32_hex"]), "big")
            need(divmod(num, 4096) == (p, k), "deck BE32 does not carry the verified physical S5 slot")
        for i in sorted({x["edge_cty_ordinal"] for x in c}):
            expected[str(i)].append(q)
        count += len(c)
    need(expected == json_strict(files[CITY]), "city deck index lost or added physical incidence")
    return {"deck_rows": len(rows), "physical_key_fragments": count,
            "exact_edge_city_index_rows": {i: len(a) for i, a in sorted(expected.items())}}


def prepare(repo, h26, capsule):
    folder, manifest, held = capsule_inputs(capsule)
    rd = held["RD"]
    token, n, extent = unpack_from("<HII", rd, 84)
    need((token,n,extent) == (4,2976,len(rd)) and len(rd)==94+60*n, "RD envelope differs")
    rd_owner = [int.from_bytes(rd[x:x+4], "little") for x in range(94, len(rd), 60)]
    primary = helper(repo, "primary")
    cty = primary.inflate_author_cty(held["CTY"])
    city_count = len(primary.cty_table(cty))
    need(city_count == 2, "wrong pinned CTY city domain")
    parcels = decode_pinned_mp0(repo, held["MP0"])
    points, roads, totals = read_sources(h26)
    bindings, incidence = stream_incident(points, roads, parcels, rd_owner, city_count, folder, manifest)
    files, sums, classes = assemble(points, bindings)
    receipt = {
        "schema": "omega010-author-pdx-exact-incidence-deck-v1",
        "base": BASE,
        "release": "NO_GO",
        "native_pdx_emitted": False,
        "provider_opened": False,
        "source_lane": "named OSM nodes with enumerated tagged families, not complete POI domain",
        "decision": "no guessed coordinate-only joins, access, selected S5, OEM class or selector words",
        "inputs": {
            "source_zip_sha256": H26, "osm_sha256": SOURCE,
            "resource_chain_009_sha256": CHAIN, "mp0_sha256": GRAPH,
            "rd_sha256": sha(rd), "cty_wire_sha256": sha(held["CTY"]), "cty_logical_sha256": sha(cty),
        },
        "source_census": dict(totals),
        "physical_incidence": dict(incidence),
        "compiled_rows": sums,
        "linked_families": dict(sorted(classes.items())),
        "physical_readback": readback_members(files),
        "detached_outputs": {name: {"sha256": sha(content), "bytes": len(content)}
                             for name, content in sorted(files.items())},
        "still_required": [
            "usable vehicle arrival evidence with an explicit directed physical choice",
            "original two selector words 1..7 and 1..3 connected to source semantics",
            "legitimate POI category and name encoding decisions",
            "correct membership and order of both OEM catalogues",
            "legitimate authored edition identity and live provider acceptance",
        ],
    }
    files[RECEIPT] = json_bytes(receipt)
    return files, receipt


def output_name(output):
    need(output.name.endswith(OUT_SUFFIX) and output.name != OUT_SUFFIX and not output.is_symlink(),
         "new private .NON_DRIVABLE.pdx-source directory required")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("build", "verify"))
    for name in ("repo","h26","capsule","output"):
        p.add_argument(f"--{name}", type=Path, required=True)
    a = p.parse_args()
    try:
        output_name(a.output)
        if a.command == "build":
            need(not a.output.exists(), "private output exists; it must not be overwritten")
        files, proof = prepare(a.repo, a.h26, a.capsule)
        if a.command == "build":
            a.output.mkdir(mode=0o700, exist_ok=False)
            for name, value in sorted(files.items()):
                with (a.output / name).open("xb") as f:
                    f.write(value)
        else:
            need({x.name for x in a.output.iterdir()} == set(files), "missing or extra private deck files")
            need(all(regular(a.output / k, len(v)) == v for k, v in files.items()), "detached deck differs")
        print(json_bytes(proof).decode("ascii"), end="")
    except (ValueError, OverflowError, OSError) as e:
        raise SystemExit(f"Author PDX010 rejected: {e}") from e


if __name__ == "__main__":
    main()
