"""H25 detached laboratory S7 transaction, bound to the exact H23 profile.

No Siemens DB files, activation/configuration, or ISO output. This independent
reader never calls the author encoder. H23 remains the eight-resource base.
"""
import argparse
import hashlib
import io
import json
import re
import zipfile
from collections import defaultdict
from pathlib import Path

BASE = "576f2da68335af929a5e67ad17c7b119fb262c0a"
ZIP_SHA = "b2a0f790a584129b45924071142719696759f57d522876998e97d28d616ddecc"
TYPED_SHA = "fb8288caf7622014e08b8ddb869cf1961db269fa83353eec3860b603ced0177e"
GRAPH_SHA = "87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"
RD_SHA = "21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108"
COUNT_RESOURCES = 23
RDS = 2976
H23_RESOURCES = frozenset(("MP0", "FEA", "CTY", "CT", "CL", "RD", "RT", "RL"))
CONTROL = (19, 24, 1106)
CONTROL_LABEL = (0, b"KOSMICHNA")
SCHEMA = "h25-disabled-address-s7-transaction-v1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canon(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse(data):
    def pairs(items):
        result = dict(items)
        require(len(result) == len(items), "duplicate JSON key")
        return result
    return json.loads(data, object_pairs_hook=pairs)


def verify_h23(archive):
    require(sha(archive) == ZIP_SHA, "H23 archive not the canonical pinned byte stream")
    with zipfile.ZipFile(io.BytesIO(archive)) as source:
        files = source.namelist()
        require(len(files) == len(set(files)), "duplicate H23 archive member")
        manifest = parse(source.read("H23-MANIFEST.json"))
        resources = manifest.get("resources", {})
        require(set(resources) == H23_RESOURCES, "wrong H23 resource set")
        require(manifest.get("release") == "NO_GO" and
                all(manifest.get(field) is False for field in ("drivable", "native_accepted", "iso_created")),
                "H23 is not disabled")
        require(manifest.get("mp0_plus64_unchanged") is True, "H23 MP0 format field changed")
        names = {r["name"] for r in resources.values()}
        require(len(names) == len(H23_RESOURCES), "duplicate H23 resource name")
        result, rd = {}, None
        for name, row in resources.items():
            data = source.read(row["name"])
            digest = sha(data)
            require(digest == row["physical_sha256"] and len(data) == row["physical_bytes"],
                    "H23 resource size/hash mismatch: " + name)
            if name == "MP0":
                require(digest == GRAPH_SHA and data.startswith(b"(*$SIEMENS&^)NO_GO"), "wrong lab graph")
            if name == "RD":
                require(digest == RD_SHA, "wrong H23 RD")
                rd = data
            result[name] = digest
    int_le = lambda raw: int.from_bytes(raw, "little")
    require(rd is not None and len(rd) == 94 + 60 * RDS and int_le(rd[84:86]) == 4 and
            int_le(rd[86:90]) == RDS and int_le(rd[90:94]) == len(rd), "H23 RD logical extent")
    city = tuple(int_le(rd[94 + i * 60:98 + i * 60]) for i in range(RDS))
    require(set(city) == {0, 1}, "H23 RD city domains differ")
    if CONTROL[2] < RDS:
        i = CONTROL[2]; z = 94 + i * 60
        require((city[i], rd[z + 24:z + 60].rstrip(bytes(1))) == CONTROL_LABEL,
                "H23 Kosmichna RD ordinal/city/label differs")
    return result, city


def expected_refs(typed, selected_rd, rd_city):
    require(sha(canon(typed)) == TYPED_SHA, "canonical H23 typed proof digest mismatch")
    require(typed.get("schema") == "h23-typed-rd-occurrence-v1" and typed.get("release") == "NO_GO" and
            typed.get("graph_sha256") == GRAPH_SHA and typed.get("rd_sha256") == RD_SHA and
            typed.get("native_accepted") is False, "wrong H23 typed revision")
    require(isinstance(selected_rd, list) and all(type(rd) is int and 0 <= rd < RDS for rd in selected_rd),
            "RD selection must be a list of valid ordinals")
    require(selected_rd == sorted(set(selected_rd)), "RD selection must be canonical and unique")
    selection = set(selected_rd) if selected_rd else set(range(RDS))
    groups = defaultdict(list)
    counts = dict(occurrences=0, two_copy_occurrences=0)
    used, seen_rd = set(), set()
    for occurrence, (city, rd, refs) in typed["records"].items():
        if rd not in selection:
            continue
        require(re.fullmatch(r"[a-f0-9]{64}", occurrence) is not None, "invalid source identity digest")
        require(type(city) is int and city == rd_city[rd], "H23 RD/occurrence city mismatch")
        require(1 <= len(refs) <= 2, "unexpected number of physical copies")
        counts["occurrences"] += 1
        counts["two_copy_occurrences"] += len(refs) == 2
        seen_rd.add(rd)
        for kind, parcel, s5 in refs:
            require(kind == "S5_EDGE" and type(parcel) is int and type(s5) is int and
                    0 <= parcel < 1 << 20 and 0 <= s5 < 1 << 12, "invalid H23 S5 reference")
            require((parcel, s5) not in used, "physical key is bound to multiple occurrences")
            used.add((parcel, s5))
            groups[parcel].append((s5, rd))
    require(seen_rd == selection, "selected RD lacks an author source occurrence")
    require(sum(map(len, groups.values())) == counts["occurrences"] + counts["two_copy_occurrences"],
            "physical copies were lost")
    if 1106 in selection:
        require(CONTROL[1:] in groups[CONTROL[0]], "canonical Kosmichna S5 absent")
    return {p: sorted(rows) for p, rows in groups.items()}, counts


def read_rows(wire):
    require(len(wire) > 0 and len(wire) % 7 == 0, "partial or empty S7 parcel")
    rows = []
    for off in range(0, len(wire), 7):
        s5 = int.from_bytes(wire[off:off + 2], "little")
        rd = int.from_bytes(wire[off + 3:off + 7], "little")
        require(s5 < 4096 and wire[off + 2] == 0 and rd < RDS, "unexpected S7 carrier, tag or RD")
        row = (s5, rd)
        require(not rows or rows[-1] < row, "duplicate or noncanonical S7 row")
        rows.append(row)
    return rows


def build(archive, typed, parcels, *, selected_rd):
    resources, city = verify_h23(archive)
    expected, counts = expected_refs(typed, selected_rd, city)
    require(isinstance(parcels, dict) and all(type(p) is int for p in parcels),
            "parcel payloads are not typed")
    require(parcels.keys() == expected.keys(), "missing or extra S7 parcel")
    staged = {}
    for parcel, rows in sorted(expected.items()):
        wire = parcels[parcel]
        require(type(wire) is bytes and len(wire) == 7 * len(rows), "S7 parcel count mismatches provenance")
        require(read_rows(wire) == rows, "S7 row differs from exact RD/S5 occurrence binding")
        staged[str(parcel)] = wire.hex()
    control_status = CONTROL[1:] in expected.get(CONTROL[0], [])
    receipt = dict(
        schema=SCHEMA, campaign_base_commit=BASE, release="NO_GO", drivable=False,
        mp0_modified=False, mp0_plus64_unchanged=True, native_session_observed=False,
        native_acceptance_count=0, iso_created=False, registration_verified=False,
        h23_archive_sha256=ZIP_SHA, h23_resources=resources, h23_resource_count=8,
        original_resource_count=COUNT_RESOURCES, new_stock_resources=0,
        typed_manifest_sha256=TYPED_SHA, graph_sha256=GRAPH_SHA, rd_sha256=RD_SHA,
        detached_s7_only=True, s8_emitted=False, s9_emitted=False,
        iof_emitted=False, il_emitted=False, house_ranges_emitted=False,
        physical_s5_refs=sum(map(len, expected.values())), **counts,
        selected_rd=(selected_rd or "ALL_H23_RD"),
        parcel_count=len(staged), s7_payloads_sha256=sha(canon(staged)),
        canonical_kosmichna_control_included=control_status,
        proof_level="independent readback against exact H23 occurrence bindings only",
    )
    return {"receipt": receipt, "detached_s7_payloads_hex": staged}


def payloads(value):
    require(isinstance(value, dict) and len(value) <= 1 << 20, "expected parcel-id to S7 wire hex map")
    result = {}
    for k, v in value.items():
        require(type(k) is str and len(k) <= 7 and re.fullmatch(r"(0|[1-9][0-9]*)", k) is not None and
                int(k) < 1 << 20, "noncanonical S7 parcel ID")
        require(type(v) is str and len(v) <= 2 * 7 * (1 << 12) and
                re.fullmatch(r"(?:[0-9a-f]{2})+", v) is not None, "noncanonical S7 wire hex")
        result[int(k)] = bytes.fromhex(v)
    return result


def compiled_view(value):
    expected_fields = {"schema", "release", "native_accepted", "installable", "graph_sha256",
                       "rd_sha256", "typed_manifest_sha256", "rd_filter", "order", "occurrences",
                       "multi_copy_occurrences", "physical_rows", "parcels"}
    require(isinstance(value, dict) and set(value) == expected_fields, "wrong S7 compiler receipt shape")
    require(value["schema"] == "h25-author-s7-detached-v1" and value["release"] == "NO_GO" and
            value["native_accepted"] is False and value["installable"] is False and
            value["graph_sha256"] == GRAPH_SHA and value["rd_sha256"] == RD_SHA and
            value["typed_manifest_sha256"] == TYPED_SHA and value["order"] == "parcel,S5,RD",
            "S7 compiler provenance/scope mismatch")
    require(isinstance(value["parcels"], list), "expected compiler parcel records")
    data, previous = {}, -1
    for parcel in value["parcels"]:
        require(type(parcel) is dict and set(parcel) == {"parcel", "rows", "wire_hex", "wire_sha256"},
                "wrong compiler parcel shape")
        p = parcel["parcel"]
        require(type(p) is int and previous < p < (1 << 20), "duplicate or noncanonical compiler parcel order")
        previous = p
        wire = payloads({str(p): parcel["wire_hex"]})[p]
        require(type(parcel["rows"]) is int and 7 * parcel["rows"] == len(wire) and
                sha(wire) == parcel["wire_sha256"], "compiler parcel checksum/count mismatch")
        data[p] = wire
    selection = value["rd_filter"]
    require(selection is None or (type(selection) is list and bool(selection)), "unexpected compiler RD filter")
    stated_counts = [value[k] for k in ("occurrences", "multi_copy_occurrences", "physical_rows")]
    require(all(type(n) is int and n >= 0 for n in stated_counts), "unexpected compiler counts")
    return data, ([] if selection is None else selection), stated_counts


def verify(transaction, archive, typed):
    require(isinstance(transaction, dict) and set(transaction) == {"receipt", "detached_s7_payloads_hex"},
            "unexpected transaction entries")
    declared = transaction["receipt"]["selected_rd"]
    require(declared == "ALL_H23_RD" or type(declared) is list, "wrong transaction scope")
    rebuilt = build(archive, typed, payloads(transaction["detached_s7_payloads_hex"]),
                    selected_rd=[] if declared == "ALL_H23_RD" else declared)
    require(canon(transaction) == canon(rebuilt), "transaction integrity/claims differ from independent rebuild")
    return rebuilt["receipt"]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    m = p.add_subparsers(dest="action", required=True)
    for action in ("stage", "verify"):
        q = m.add_parser(action)
        q.add_argument("h23_archive", type=Path)
        q.add_argument("h23_typed", type=Path)
        if action == "stage":
            q.add_argument("s7_compiler_json", type=Path)
            q.add_argument("new_transaction", type=Path)
            q.add_argument("--rd", type=int, action="append")
        else:
            q.add_argument("transaction", type=Path)
    opts = p.parse_args()
    archive = opts.h23_archive.read_bytes()
    typed = parse(opts.h23_typed.read_bytes())
    if opts.action == "stage":
        require(opts.new_transaction.name.endswith(".s7lab.json"), "output must end in .s7lab.json")
        require(not opts.new_transaction.exists(), "will not overwrite existing transaction")
        staged, chosen, declared_counts = compiled_view(parse(opts.s7_compiler_json.read_bytes()))
        require(opts.rd is None or sorted(opts.rd) == chosen, "S7 selection differs from requested scope")
        transaction = build(archive, typed, staged, selected_rd=chosen)
        require([transaction["receipt"][k] for k in ("occurrences", "two_copy_occurrences", "physical_s5_refs")]
                == declared_counts, "compiler counts differ from independent rebuild")
        with opts.new_transaction.open("xb") as out:
            out.write(canon(transaction) + b"\n")
        receipt = transaction["receipt"]
    else:
        receipt = verify(parse(opts.transaction.read_bytes()), archive, typed)
    print(json.dumps(receipt, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
