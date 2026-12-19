"""Independent reader of two held MF005 offline output directories.

The reader does not import or run the writer, recompute lengths, create a disc
filesystem, or issue a GO. It verifies whole resource bytes, typed lineage,
and the exact deltas proved in MF003/004. No source rows/address strings are
serialized into the receipt.
"""
from __future__ import annotations

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import stat
from struct import Struct, unpack_from
from zipfile import ZipFile
import zlib

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
ARCHIVE_SHA = "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"
ARCHIVE_PREFIX = "H26-METRIC.NON_DRIVABLE/"
FROZEN_NAME = "H26-MAP-FACTORY-002-MANIFEST.json"
FROZEN_SHA = "da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad"
HELD_NAME = "NON_DRIVABLE-MANIFEST.json"
NEW_MP0 = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
NEW_FEA = "eecf41157a40f9e2d410ba57b5536fbf913c31feaa1f75dd2234fd52db9710f8"
S5_WORDS_PIN = "3ffed9f778a29dd540ccd6e5fb9c6e6a0046a74726de4cfa3e5fd482c0729b47"
ROLE_SET = frozenset("CL CT CTY FEA MP0 RD RL RT".split())
MISSING = sorted("ABC AFF ASC CNY IL IOF MG1 MG2 MG3 PDX PTI PTP STT TYP ZONE.CFG".split())
LEGACY_SCALE_KEYS = tuple(range(1, 14))
PINNED_SCALE_KEYS = (50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000, 200000, 500000)
AREA = Struct("<iiiiIHH")
S7 = Struct("<HBI")
SLOT = Struct("<HH")
CAT_START = 114
DIRECTORY = 46
MAGIC = b"(*$SIEMENS&^)"
MAX_RESOURCE = 3_000_000


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return sha256(raw).hexdigest()


def strict_json(raw):
    def pairs(seq):
        d = dict(seq)
        need(len(d) == len(seq), "duplicate field in JSON")
        return d

    def fail(v):
        raise ValueError("non-finite number in JSON")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=fail)


def path_identity(path, predicate):
    desc = path.lstat()
    need(predicate(desc.st_mode), "symbolic or unexpected output entry")
    return desc.st_dev, desc.st_ino


def read_bounded(path, limit):
    desc = path.lstat()
    need(stat.S_ISREG(desc.st_mode) and 0 < desc.st_size <= limit,
         "unreviewed local file type/size")
    with path.open("rb") as file:
        raw = file.read(limit + 1)
    need(len(raw) == desc.st_size, "local file length changed")
    return raw


def freeze(zpath):
    path_identity(zpath, stat.S_ISREG)
    with zpath.open("rb") as f:
        need(file_digest(f, "sha256").hexdigest() == ARCHIVE_SHA,
             "wrong exact MF002 source archive")
    with ZipFile(zpath) as z:
        need(len(z.namelist()) == len(set(z.namelist())), "duplicate archive names")
        frozen = z.read(ARCHIVE_PREFIX + FROZEN_NAME)
        need(sha(frozen) == FROZEN_SHA, "wrong frozen MF002 manifest")
        m = strict_json(frozen)
        need(set(m["resources"]) == ROLE_SET and m["release"] == "NO_GO"
             and m["installable"] is False and m["native_accepted"] is False, "wrong frozen source scope")
        out = {}
        for role, ref in sorted(m["resources"].items()):
            inf = z.getinfo(ARCHIVE_PREFIX + ref["file"])
            need(inf.file_size == ref["bytes"] and 0 < inf.file_size <= MAX_RESOURCE,
                 "unreviewed archive resource size")
            b = z.read(inf)
            need(sha(b) == ref["sha256"], "archive member SHA-256 mismatch")
            out[role] = b
    return out


def loaded_held(directory):
    paths = [path_identity(directory, stat.S_ISDIR)]
    need({p.name for p in directory.iterdir()} == {HELD_NAME, "held"}, "unlisted item at held root")
    inner = directory / "held"
    paths.append(path_identity(inner, stat.S_ISDIR))
    need({p.name for p in inner.iterdir()} == {f"{r}.NON_DRIVABLE.lab" for r in ROLE_SET},
         "unexpected file in laboratory resource roster")
    doc_path = directory / HELD_NAME
    paths.append(path_identity(doc_path, stat.S_ISREG))
    raw = read_bounded(doc_path, 16000)
    document = strict_json(raw)
    need(type(document) is dict and set(document) == {
        "base", "contents_missing_vs_original_comparison_catalog_not_a_boot_requirement_list",
        "drivable", "installable", "iso_created", "mp0_changed_offsets",
        "mp0_unchanged_body_sha256", "native_registration_observed",
        "release", "resources", "schema", "source_archive_sha256", "source_manifest_sha256",
    }, "unreviewed field in held manifest")
    need(document.get("schema") == "omega005-held-offline-transaction-v1"
         and document.get("base") == BASE and document.get("release") == "NO_GO"
         and document.get("source_archive_sha256") == ARCHIVE_SHA
         and document.get("source_manifest_sha256") == FROZEN_SHA
         and document.get("contents_missing_vs_original_comparison_catalog_not_a_boot_requirement_list") == MISSING,
         "unexpected held manifest lineage or inventory")
    for flag in ("installable", "drivable", "iso_created", "native_registration_observed"):
        need(document.get(flag) is False, "held manifest contains unsupported release claim")
    need(set(document["resources"]) == ROLE_SET, "wrong held manifest resources")

    resources = {}
    for r in sorted(ROLE_SET):
        name = f"{r}.NON_DRIVABLE.lab"
        record = document["resources"][r]
        need(type(record) is dict and set(record) == {
            "bound_to_experimental_mp0_sha256", "bytes", "file", "previous_sha256", "sha256"
        } and record["file"] == "held/" + name and record["bound_to_experimental_mp0_sha256"] == NEW_MP0,
             "mixed or unreviewed typed resource binding")
        fpath = inner / name
        paths.append(path_identity(fpath, stat.S_ISREG))
        data = read_bounded(fpath, MAX_RESOURCE)
        need(type(record["bytes"]) is int and len(data) == record["bytes"]
             and sha(data) == record["sha256"], "held resource bytes disagree with manifest")
        resources[r] = data
    return document, raw, resources, paths


def changed(a, b):
    need(len(a) == len(b), "resource length changed")
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def mp0_payload_summary(file, rd_count):
    need(len(file) >= CAT_START and file[:19] == MAGIC + b"NO_GO\0"
         and file[32:64] == bytes(32), "wrong detached MP0 marker or unexpected edition")
    n = unpack_from("<I", file, 86)[0]
    need(n == 82 and unpack_from("<H", file, 112)[0] == n, "different MP0 parcel count")
    catalogue = [AREA.unpack_from(file, CAT_START + AREA.size * i) for i in range(n)]
    cursor = CAT_START + 28 * n
    for west, south, east, north, at, raw_n, comp_n in sorted(catalogue, key=lambda row: row[4]):
        need(west <= east and south <= north and at == cursor
             and DIRECTORY <= raw_n <= 65535 and 0 < comp_n <= raw_n and at + comp_n <= len(file),
             "invalid or different physical MP0 parcel extent")
        cursor += comp_n
    need(cursor == len(file), "unexpected MP0 tail")
    counts = {"parcels": n, "physical_s5": 0, "physical_s7": 0, "physical_s8": 0,
              "physical_s9": 0, "physical_s10": 0, "length_2": 0, "length_3": 0}
    words = []
    observed_rd = set()
    kosmichna = None
    for parcel, row in enumerate(catalogue):
        at, nraw, ncomp = row[4:]
        packed = file[at:at + ncomp]
        if ncomp == nraw:
            raw = packed
        else:
            d = zlib.decompressobj()
            raw = d.decompress(packed, nraw + 1)
            need(d.eof and not d.unconsumed_tail and not d.unused_data,
                 "inexact MP0 compressed parcel framing")
        need(len(raw) == nraw and len(raw) >= DIRECTORY, "wrong MP0 parcel decode size")
        sections = [SLOT.unpack_from(raw, 4 * i) for i in range(11)]
        extents = [off for off, count in sections] + [len(raw)]
        need(extents[0] == DIRECTORY and extents == sorted(extents)
             and extents[-2] + unpack_from("<H", raw, 44)[0] == len(raw),
             "inconsistent MP0 parcel directory")
        edge_at, edge_n = sections[5]
        road_at, road_n = sections[7]
        need(0 < edge_n <= 4096 and edge_at + 14 * edge_n == extents[6]
             and road_at + S7.size * road_n == extents[8], "unexpected S5 or S7 record widths")
        need(all(sections[i][1] == 0 and extents[i] == extents[i+1] for i in (8, 9, 10)),
             "new S8/S9/S10 data emitted in a version-only graph")
        counts["physical_s5"] += edge_n
        counts["physical_s7"] += road_n
        for j in range(edge_n):
            v = unpack_from("<I", raw, edge_at + 14 * j + 10)[0]
            need(v > 1, "unexpected metric sentinel")
            words.append([parcel, j, v])
            if v == 2:
                counts["length_2"] += 1
            if v == 3:
                counts["length_3"] += 1
        prior = -1
        for j in range(road_n):
            edge, tag, rd = S7.unpack_from(raw, road_at + j*S7.size)
            need(prior < edge < edge_n and tag == 0 and rd < rd_count, "invalid typed S7->S5/RD")
            prior = edge
            observed_rd.add(rd)
            if parcel == 80 and edge == 24:
                kosmichna = (rd, words[-edge_n + edge][2])
    packed_words = json.dumps(words, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    need(sha(packed_words) == S5_WORDS_PIN and counts["physical_s5"] == 116090
         and counts["physical_s7"] == 44204 and counts["length_2"] == 264 and counts["length_3"] == 0
         and kosmichna == (1106, 60) and observed_rd == set(range(rd_count)),
         "not the exact unchanged metric and RD evidence")
    counts.update({
        "ordered_original_metric_words_sha256": sha(packed_words),
        "rd_ordinal_domain_covered_by_s7": len(observed_rd),
        "kosmichna_regression": {"physical_key": "0x00050018", "rd_ordinal": kosmichna[0],
                                "stored_metric_word": kosmichna[1]},
        "max_raw_parcel_bytes": max(row[-2] for row in catalogue),
        "max_packed_parcel_bytes": max(row[-1] for row in catalogue),
        "computed_metrics_here": False,
    })
    return counts


def compare_fea(old, candidate):
    old_count, new_count = unpack_from(">I", old, 88)[0], unpack_from(">I", candidate, 88)[0]
    need(old_count == new_count == 4 and candidate[:13] == MAGIC and candidate[64:66] == b"08",
         "unexpected FEA detached header fields")
    need(old[:88] == bytes(88) and candidate[13:64] == bytes(51) and candidate[66:88] == bytes(22),
         "unknown FEA metadata written")
    starts = [100 + 76*i for i in range(4)]
    counts = [unpack_from(">I", old, p+36)[0] for p in starts]
    need(counts == [4, 3, 2, 4] and counts == [unpack_from(">I", candidate, p+36)[0] for p in starts],
         "wrong FEA scale count")
    keys = [p + 40 + 4*j for p, c in zip(starts, counts, strict=True) for j in range(c)]
    words = lambda b, at: tuple(unpack_from(">I", b, x)[0] for x in at)
    need(words(old, keys) == LEGACY_SCALE_KEYS and words(candidate, keys) == PINNED_SCALE_KEYS,
         "wrong FEA scale projection")
    offs = changed(old, candidate)
    fields = {x+d for x in keys for d in range(4)}
    need(len(offs) == 41 and set(offs) <= fields | set(range(13)) | {64, 65}
         and candidate[404:] == old[404:], "FEA mutated outside the metadata proof")
    before_kinds, after_kinds = (words(file, [p+32 for p in starts]) for file in (old, candidate))
    need(before_kinds == after_kinds == (0, 0, 0, 0), "coarse feature kind drift")
    return {
        "physical_change_count_vs_mf002": len(offs), "changed_offsets_vs_mf002": offs,
        "scale_word_offsets": keys, "exact_scale_words": PINNED_SCALE_KEYS,
        "descriptor_kind_words": after_kinds, "after_outer_descriptor_tables_sha256": sha(candidate[404:]),
        "directory_and_cell_bytes_identical": True, "native_selector_not_invoked_here": True,
    }


def run(source_archive, a, b):
    source = freeze(source_archive)
    one, bytes_a, files_a, ids_a = loaded_held(a)
    two, bytes_b, files_b, ids_b = loaded_held(b)
    need(len(set(ids_a + ids_b)) == len(ids_a + ids_b), "directories or files are aliased")
    need(bytes_a == bytes_b and files_a == files_b, "held outputs differ")
    for role in ROLE_SET:
        need(one["resources"][role]["previous_sha256"] == sha(source[role]), "wrong resource source SHA")
        if role not in ("MP0", "FEA"):
            need(source[role] == files_a[role], "untouched resource bytes changed")
    mp0 = files_a["MP0"]
    delta = changed(source["MP0"], mp0)
    need(delta == list(range(64,69)) and delta == one["mp0_changed_offsets"]
         and mp0[64:80] == b"4.4.3".ljust(16, b"\0") and sha(mp0) == NEW_MP0
         and mp0[94:] == source["MP0"][94:] and sha(mp0[94:]) == one["mp0_unchanged_body_sha256"],
         "version-only MP0 candidate does not match expected physical bytes")
    rd = files_a["RD"]
    nrd, logical_size = unpack_from("<II", rd, 86)
    need(nrd == 2976 and logical_size == len(rd) == 94 + nrd*60, "unexpected held RD domain")
    graph = mp0_payload_summary(mp0, nrd)
    fea = files_a["FEA"]
    need(sha(fea) == NEW_FEA, "wrong exact disabled FEA candidate")
    fea_summary = compare_fea(source["FEA"], fea)
    return {
        "schema": "omega-map-factory-005-independent-held-readback-v1",
        "base_commit": BASE, "source_archive_sha256": ARCHIVE_SHA,
        "source_manifest_sha256": FROZEN_SHA, "held_manifest_sha256": sha(bytes_a),
        "two_distinct_output_directories_and_inodes": True,
        "all_held_files_and_manifest_equal": True,
        "resources": {r: {"bytes": len(v), "sha256": sha(v),
                          "previous_sha256": sha(source[r]), "unchanged": v == source[r]}
                      for r, v in sorted(files_a.items())},
        "graph": graph, "mp0_version_only_offsets": delta,
        "mp0_after_header94_sha256": sha(mp0[94:]), "mp0_edition48_blank": True,
        "fea": fea_summary, "missing_against_comparison_catalog_not_boot_required": MISSING,
        "did_not_emit_authored_region_or_native_open": True, "native_provider_observed": False,
        "installable": False, "drivable": False, "media_or_iso_written": False,
        "release": "NO_GO",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("source_archive", "held_a", "held_b"):
        p.add_argument(arg, type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.source_archive, a.held_a, a.held_b), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
