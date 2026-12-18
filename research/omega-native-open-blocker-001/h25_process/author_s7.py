"""Deterministic S7 association compiler for the exact H23 dual-city lab inputs.

Output is a detached set of per-parcel seven-byte records, not a parcel patch,
map upgrade, house-number catalogue, destination, or installable resource.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "h23_process"))
from typed_reissue import Graph, Ref, S5, SCHEMA as TYPED_SCHEMA, strict_json
from typed_reissue import NEW_GRAPH, NEW_BINDING
from occurrence_binding import canon

TYPED_PIN = "fb8288caf7622014e08b8ddb869cf1961db269fa83353eec3860b603ced0177e"
RD_PIN = "21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108"
IDENTITY = "8f93b19215c11ecc4ce1a0bad9870dc2aefb1b721c4c492aeebf3bfa8df3d966"
CONTROL = (0, 1106, [[S5, 19, 24]])
SCHEMA = "h25-author-s7-detached-v1"
ROW = struct.Struct("<HBI")


def digest(data):
    return sha256(data).hexdigest()


def need(flag, reason):
    if not flag:
        raise ValueError(reason)


def s7_manifest(graph, rd, typed, rd_selection=None):
    need(graph.digest == NEW_GRAPH, "wrong base graph")
    need(type(rd) is bytes and digest(rd) == RD_PIN, "wrong base RD")
    need(digest(canon(typed)) == TYPED_PIN, "wrong typed provenance revision")
    need(typed["schema"] == TYPED_SCHEMA and typed["release"] == "NO_GO"
         and typed["graph_sha256"] == graph.digest
         and typed["rd_sha256"] == digest(rd)
         and typed["occurrence_binding_sha256"] == NEW_BINDING
         and typed["native_accepted"] is False, "mixed typed RD/MP0 revision")
    need(typed["records"][IDENTITY] == list(CONTROL), "wrong Kosmichna binding")
    n = struct.unpack_from("<I", rd, 86)[0]
    need(n == 2976 and len(rd) == 94+60*n, "unexpected RD extent")
    if rd_selection is not None:
        chosen = tuple(rd_selection)
        need(bool(chosen) and all(type(i) is int and 0 <= i < n for i in chosen)
             and len(set(chosen)) == len(chosen), "bad RD selection")
        rd_filter = sorted(chosen)
        selected = frozenset(rd_filter)
    else:
        rd_filter = selected = None
    by_parcel, seen, represented = {}, set(), set()
    occ = copies = 0
    for city, owner, refs in typed["records"].values():
        if selected is not None and owner not in selected:
            continue
        need(0 <= owner < n and struct.unpack_from("<I", rd, 94+60*owner)[0] == city,
             "RD city/ordinal conflict")
        need(bool(refs), "no physical copy")
        occ += 1
        copies += len(refs)>1
        represented.add(owner)
        for kind, parcel, edge in refs:
            need(kind == S5 and 0 <= edge < 4096 and 0 <= parcel < (1<<20), "not level-0 S5")
            graph.resolve(Ref(graph.digest, S5, parcel, edge), S5)
            need((parcel, edge) not in seen, "physical edge reused")
            seen.add((parcel,edge))
            by_parcel.setdefault(parcel, []).append((edge, owner))
    need(represented == (set(range(n)) if selected is None else selected), "RD not represented")
    parcels = []
    for parcel, rows in sorted(by_parcel.items()):
        # Author convention for this laboratory profile. No OEM global order claim.
        data = b"".join(ROW.pack(edge, 0, owner) for edge, owner in sorted(rows))
        readback = [(int.from_bytes(data[i:i+2], "little"), int.from_bytes(data[i+3:i+7], "little"))
                    for i in range(0, len(data), ROW.size)]
        need(readback == sorted(rows) and all(x == 0 for x in data[2::7]), "S7 byte check")
        parcels.append(dict(parcel=parcel, rows=len(rows), wire_hex=data.hex(), wire_sha256=digest(data)))
    return dict(schema=SCHEMA, release="NO_GO", native_accepted=False, installable=False,
                graph_sha256=graph.digest, rd_sha256=digest(rd), typed_manifest_sha256=TYPED_PIN,
                rd_filter=rd_filter, order="parcel,S5,RD", occurrences=occ,
                multi_copy_occurrences=copies, physical_rows=len(seen), parcels=parcels)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("graph", "reader", "rd", "typed", "output"):
        p.add_argument(field, type=Path)
    p.add_argument("--rd-ordinal", action="append", type=int)
    a = p.parse_args()
    graph = Graph.load(a.graph, a.reader, NEW_GRAPH)
    result = s7_manifest(graph, a.rd.read_bytes(), strict_json(a.typed.read_bytes()), a.rd_ordinal)
    out = canon(result)+b"\n"
    with a.output.open("xb") as f:
        f.write(out)
    print(json.dumps({k:v for k,v in result.items() if k!="parcels"} |
                     {"sha256":digest(out),"parcels":len(result["parcels"])}, sort_keys=True))


if __name__ == "__main__":
    main()

