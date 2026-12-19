"""Independent exact-MF002 S7/crosswalk projection; no IOF/IL resource is emitted."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import iter_unpack, unpack_from
import zlib

from mf002_replay_audit import MP0, MP0_NAME, REBOUND, canonical, check, json_data, regular

CROSSWALK_PIN = "463a8f2d7713c3dcc02d99b97ab08c22c78786b79e3f979029498ded5556cee7"
RD_PIN = "21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108"


def read_named_keys(mp0):
    n = unpack_from("<I", mp0, 86)[0]
    named, s5_total = {}, 0
    for p in range(n):
        at, logical, stored = unpack_from("<IHH", mp0, 114 + 24*p + 16)
        packed = mp0[at:at+stored]
        if stored == logical:
            block = packed
        else:
            decoder = zlib.decompressobj()
            block = decoder.decompress(packed, logical + 1)
            check(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
                  "not a complete parcel stream")
        check(len(block) == logical, "wrong S7 parcel block length")
        count_s5 = unpack_from("<H", block, 22)[0]
        s7, count_s7, s8, count_s8, s9, count_s9 = unpack_from("<HHHHHH", block, 28)
        check(s7 + 7*count_s7 == s8 == s9 and count_s8 == count_s9 == 0,
              "not the unchanged S7-only profile")
        s5_total += count_s5
        for ordinal, tag, road in iter_unpack("<HBI", block[s7:s8]):
            key = (p, ordinal)
            check(key not in named and tag == 0 and ordinal < count_s5 and road < 2976,
                  "bad physical named edge")
            named[key] = road
    check((n, s5_total, len(named)) == (82, 116090, 44204), "graph census drift")
    return named


def project(tx):
    paths = ("disabled/" + MP0_NAME, REBOUND, "disabled/DUAL.NON_DRIVABLE.rdlogical")
    mp0, crosswalk, rd = [regular(tx, nm).read_bytes() for nm in paths]
    check([sha256(b).hexdigest() for b in (mp0, crosswalk, rd)] == [MP0, CROSSWALK_PIN, RD_PIN],
          "wrong MP0 / RD / source binding")
    named = read_named_keys(mp0)
    c = json_data(crosswalk)
    check(len(c["records"]) == 114653 and c["summary"]["mp0_sha256"] == MP0,
          "wrong logical source ledger")
    cities = [unpack_from("<I", rd, 94 + row*60)[0] for row in range(2976)]
    with sqlite3.connect(":memory:") as sql:
        sql.execute("CREATE TABLE arm (head INTEGER, rd INTEGER, way INTEGER, i INTEGER, "
                    "seam INTEGER, PRIMARY KEY (head, rd, way, i)) WITHOUT ROWID")
        insert_rows, seen_names = [], set()
        for way, i, _a, _b, _forward, h0, h1, copies in c["records"]:
            keys = [(r[0], r[1]) for r in copies]
            labels = {named.get(key) for key in keys}
            check(len(labels) == 1, "reciprocal copies do not agree on RD")
            (label,) = labels
            if label is not None:
                check(not (set(keys) & seen_names), "one physical name assigned twice")
                seen_names.update(keys)
                for p, head in (h0, h1):
                    check(0 <= head < 4096, "not a typed packed S4 head")
                    insert_rows.append((4096*p + head, label, way, i, int(len(keys) == 2)))
        check(seen_names == set(named) and len(insert_rows) == 86748, "S7 coverage drift")
        sql.executemany("INSERT INTO arm VALUES (?, ?, ?, ?, ?)", insert_rows)

        # This relational projection does not use the primary witness parser.
        # One verified logical occurrence has at most one road label, so the two
        # distinct labels of a self-join cannot have come from one source edge.
        sql.execute("CREATE TABLE grouped AS SELECT head, rd, min(seam) AS all_seam, "
                    "max(seam) AS any_seam FROM arm GROUP BY head, rd")
        sql.execute("CREATE INDEX grouped_head ON grouped(head, rd)")
        tuples = list(sql.execute(
            "SELECT a.rd, b.rd, a.head, (a.all_seam OR b.all_seam), (a.any_seam OR b.any_seam) "
            "FROM grouped a JOIN grouped b ON a.head = b.head AND a.rd < b.rd "
            "ORDER BY a.rd,b.rd,a.head"))
        rows = []
        for a, b, h, _seam_required, _seam_some in tuples:
            endpoints = [list(sql.execute("SELECT way, i FROM arm WHERE head = ? AND rd = ? "
                                         "ORDER BY way, i", (h, t))) for t in (a, b)]
            rows.append((a, b, h, *endpoints))

    return {
        "distinct_undirected_candidates": len({(a, b) for a, b, _, _, _ in tuples}),
        "physical_head_pair_witnesses": len(tuples),
        "junction_witness_heads": len({h for _, _, h, _, _ in tuples}),
        "requires_a_cross_parcel_arm": sum(required for _, _, _, required, _ in tuples),
        "has_a_cross_parcel_arm": sum(some for _, _, _, _, some in tuples),
        "cross_city_witnesses": sum(cities[a] != cities[b] for a, b, _, _, _ in tuples),
        "kosmichna_distinct_targets": len({(b if a == 1106 else a)
                                           for a, b, _, _, _ in tuples if 1106 in (a, b)}),
        "kosmichna_physical_witnesses": sum(1106 in (a, b) for a, b, _, _, _ in tuples),
        "witness_rows_sha256": sha256(canonical(rows)).hexdigest(),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("transaction", type=Path)
    p.add_argument("primary_witness_receipt", type=Path)
    args = p.parse_args()
    try:
        actual = project(args.transaction)
        witness_bytes = args.primary_witness_receipt.read_bytes()
        witness = json_data(witness_bytes)
        check(witness["pins"]["mp0"] == MP0 and witness["pins"]["crosswalk"] == CROSSWALK_PIN
              and witness["iof_il_emitted"] is False and witness["native_accepted"] is False,
              "primary evidence is not the pinned candidate census")
        counts = witness["counts"]
        expected = dict(distinct_undirected_candidates=counts["undirected_pairs"],
                        physical_head_pair_witnesses=counts["physical_head_pair_witnesses"],
                        junction_witness_heads=counts["junction_witness_heads"],
                        requires_a_cross_parcel_arm=counts["needs_at_least_one_cross_parcel_arm_head_pair_witnesses"],
                        has_a_cross_parcel_arm=counts["at_least_one_cross_parcel_arm_head_pair_witnesses"],
                        cross_city_witnesses=counts["cross_city_head_pair_witnesses"],
                        kosmichna_distinct_targets=witness["control_rd_1106_candidate_targets"],
                        kosmichna_physical_witnesses=witness["control_rd_1106_head_target_witnesses"],
                        witness_rows_sha256=witness["witness_rows_sha256"])
        check(actual == expected, "independent intersection projection differs from witness")
        print(json.dumps(dict(schema="map-factory-003-s7-sql-crosscheck-v1",
                              method="direct S7 record loop + typed source crosswalk SQL join",
                              mp0_sha256=MP0, primary_witness_receipt_sha256=sha256(witness_bytes).hexdigest(),
                              counts=actual, independent_match=True, emits_iof_il=False,
                              proves_oem_selection=False, native_accepted=False, release="NO_GO"),
                         indent=2, sort_keys=True))
    except (ValueError, KeyError, TypeError, IndexError, OSError) as exc:
        p.exit(2, f"cross-check blocked: {exc}\n")


if __name__ == "__main__":
    main()
