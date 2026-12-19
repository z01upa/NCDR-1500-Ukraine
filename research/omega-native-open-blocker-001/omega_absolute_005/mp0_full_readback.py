"""Writer-independent structural readback and offline revision bind. Never promotes a map."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
from struct import iter_unpack, unpack_from
from zipfile import ZipFile
import zlib

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
SOURCE = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
CANDIDATE = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
CANDIDATE_HEAD = "2a49ed521ddbf0a88a13a8ed85abf2b065b79dd1e474695a1322881cfa88f3a4"
GRAPH = "69201188e6ee4469332452197b8ed89aed29bedff08b5d816732ea58ebf15094"
S5_WORDS = "3ffed9f778a29dd540ccd6e5fb9c6e6a0046a74726de4cfa3e5fd482c0729b47"
ARCHIVE = "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"
MANIFEST = "da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad"
RECORDS = "ddc59a1ba63f0ae949e542567f1866fb32e7d113fcacaa1f8df24869520b739d"
PROVENANCE = "213c2a7b5a985ee971d15d04691790f107c73801f69cff1abc5b667f7e475e0e"
OSM = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
ZIP_ROOT = "H26-METRIC.NON_DRIVABLE/"
TYPES = frozenset(("CL", "CT", "CTY", "FEA", "MP0", "RD", "RL", "RT"))
SIZE = 1_577_462
RD = 2976


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canon(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def json_strict(raw):
    def pairs(items):
        value = dict(items)
        need(len(items) == len(value), "duplicate JSON field")
        return value

    def bad_constant(value):
        raise ValueError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad_constant)


def regular(path, size):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    need(not path.is_symlink(), "refuse symbolic link")
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_size == size, "unexpected file type or extent")
        raw = fh.read(size+1)
    need(len(raw) == size, "changed file size")
    return raw, (st.st_dev, st.st_ino)


def exact_delta(before, after):
    need(len(before) == len(after) == SIZE, "changed complete MP0 extent")
    edits = [i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]
    need(edits == list(range(64, 69)), "not an exactly five-byte MP0 version-only transition")
    need(before[32:80] == bytes(48) and after[32:64] == bytes(32)
         and after[64:80] == b"4.4.3" + bytes(11)
         and before[80:] == after[80:], "edition or graph bytes changed")
    need(digest(before) == SOURCE and digest(after) == CANDIDATE
         and digest(after[:94]) == CANDIDATE_HEAD
         and digest(after[94:]) == GRAPH, "exact input/output pins do not match")
    return edits


def inflate(packed, count):
    if len(packed) == count:
        return packed
    z = zlib.decompressobj()
    payload = z.decompress(packed, count+1)
    need(z.eof and not z.unused_data and not z.unconsumed_tail and len(payload) == count,
         "compressed parcel is truncated, oversize or concatenated")
    return payload


def coordinates(block, count, signed_x):
    cursor = 0
    out = []
    while cursor < len(block):
        need(cursor+10 <= len(block), "truncated coordinate run")
        spans, x, y = unpack_from("<Hii", block, cursor)
        cursor += 10
        need(spans < count-len(out) and cursor+4*spans <= len(block),
             "coordinate run crosses count or extent")
        out.append((x,y))
        for _ in range(spans):
            dx = int.from_bytes(block[cursor:cursor+2], "little", signed=signed_x)
            dy = int.from_bytes(block[cursor+2:cursor+4], "little", signed=True)
            x, y = x+dx, y+dy
            out.append((x,y))
            cursor += 4
    need(len(out) == count, "coordinate section count mismatch")
    return out


@dataclass
class Parcel:
    bounds: tuple
    position: list
    foreign: list
    heads: dict
    edge: list
    street: dict
    raw_hash: str


def read_parcel(raw, box):
    sections = list(iter_unpack("<HH", raw[:44]))
    need(46 <= len(raw) <= 65535, "raw parcel extent")
    pts = [r[0] for r in sections] + [len(raw)]
    n = [r[1] for r in sections]
    need(len(sections) == 11 and pts[0] == 46 and pts == sorted(pts)
         and pts[10] + unpack_from("<H", raw, 44)[0] == len(raw),
         "MP0 inner section directory")
    need(all(n[i] == 0 and pts[i] == pts[i+1] for i in (1,3,6,8,9,10)),
         "expected the frozen straight/S7-only resource family")
    need(n[0] == n[4] and n[4] > 0 and 1 <= n[5] <= 4096
         and all(pts[i+1]-pts[i] == w*n[i] for i,w in ((4,10),(5,14),(7,7))),
         "wrong S4/S5/S7 section lengths")
    pos = coordinates(raw[pts[0]:pts[1]], n[0], False)
    ext = coordinates(raw[pts[2]:pts[3]], n[2], True)
    need(len(ext) == len(set(ext)) and box == (min(x for x,y in pos), min(y for x,y in pos),
                                               max(x for x,y in pos), max(y for x,y in pos)),
         "parcel bbox or external coordinate alias")
    heads = {}
    k = 0
    while k < n[4]:
        off = pts[4]+10*k
        degree = raw[off] & 15
        span = 1 if degree < 5 else 2
        need(1 <= degree <= 7 and k+span <= n[4], "invalid S4 head")
        if span == 2:
            need(raw[off] == degree and pos[k] == pos[k+1] and raw[off+2:off+4] == b"\0\0",
                 "wrong S4 continuation")
            ptr, bits = off+4, raw[off+1]
        else:
            need(raw[off+1] == 0, "wrong S4 compact reserved byte")
            ptr, bits = off+2, raw[off] >> 4
        refs = unpack_from(f"<{degree}H", raw, ptr)
        need(len(set(refs)) == degree and max(refs) < n[5] and bits >> degree == 0
             and not any(raw[ptr+2*degree:off+10*span]), "S4 directed incidence bounds/tail")
        heads[k] = {e: (bits >> i) & 1 for i,e in enumerate(refs)}
        k += span
    topology = {k:{} for k in heads}
    used_ext = set()
    edge = []
    for i,(flag, detail, e0, e1, word) in enumerate(iter_unpack("<H4sHHI", raw[pts[5]:pts[6]])):
        ends = ((bool(flag & 0x1000),e0),(bool(flag & 0x2000),e1))
        need(not flag & 0x8000 and flag & 0x3000 != 0x3000
             and word >= 2, "unexpected S10 flag, two foreign endpoints, or placeholder word")
        for side,(foreign, ordinal) in enumerate(ends):
            if foreign:
                need(ordinal < n[2], "foreign S2 overflow")
                used_ext.add(ordinal)
            else:
                need(ordinal in heads and i not in topology[ordinal], "missing local S4 or loop")
                topology[ordinal][i] = side
        edge.append((flag,detail,ends,word))
    need(heads == topology and used_ext == set(range(n[2])), "S4 incidence/S2 regression")
    street = {}
    last = -1
    for ordinal, tag, rd in iter_unpack("<HBI", raw[pts[7]:pts[8]]):
        need(tag == 0 and last < ordinal < n[5] and rd < RD, "unordered or invalid S7/RD link")
        street[ordinal] = rd
        last = ordinal
    return Parcel(box, pos, ext, heads, edge, street, digest(raw))


def parse_wire(blob):
    need(len(blob) == SIZE and b"NO_GO\0" in blob[:32], "wrong disabled graph")
    count, tail = unpack_from("<II",blob,86)
    need(count == 82 and unpack_from("<H", blob,112)[0] == count and tail == 0,
         "frozen catalogue count or unresolved extent changed")
    table_stop = 114+count*24
    payload_at = table_stop+count*4
    need(not any(blob[table_stop:payload_at]), "unknown catalogue auxiliary is not zero")
    table = list(iter_unpack("<iiiiIHH",blob[114:table_stop]))
    next_p = payload_at
    physical = []
    for i, (_,_,_,_,offset,length,stored) in sorted(enumerate(table),key=lambda x:x[1][4]):
        need(offset == next_p and 46 <= length <= 65535 and 0 < stored <= length
             and offset+stored <= len(blob), "catalogue gap, overlap or wrong physical/logical size")
        physical.append(i)
        next_p += stored
    need(next_p == len(blob), "extra MP0 bytes")
    parcels = [read_parcel(inflate(blob[off:off+stored],n), (west,south,east,north))
               for west,south,east,north,off,n,stored in table]
    need(unpack_from("<iiii",blob,94) == (
        min(p.bounds[0] for p in parcels), min(p.bounds[1] for p in parcels),
        max(p.bounds[2] for p in parcels), max(p.bounds[3] for p in parcels)),
        "global bounds disagree with parcel boxes")
    words = [[p,k,e[3]] for p,record in enumerate(parcels) for k,e in enumerate(record.edge)]
    need(len(words) == 116090 and digest(canon(words)) == S5_WORDS, "frozen physical S5 fingerprint")
    need(sum(len(p.street) for p in parcels) == 44204
         and {rd for p in parcels for rd in p.street.values()} == set(range(RD)),
         "exact S7 domain/coverage")
    return parcels, table, physical, words


def zip_bytes(z, name, size, pin):
    info = z.getinfo(ZIP_ROOT+name)
    need(info.file_size == size and not info.is_dir()
         and not stat.S_ISLNK(info.external_attr >> 16), "archive member type/size")
    data = z.read(info)
    need(len(data) == size and digest(data) == pin, "archive member digest mismatch")
    return data


def archive_inputs(path):
    raw, _ = regular(path, 11_637_626)
    need(digest(raw) == ARCHIVE, "not the known frozen MF002 archive")
    from io import BytesIO
    with ZipFile(BytesIO(raw)) as z:
        names = z.namelist()
        need(len(names) == len(set(names)), "duplicate ZIP member")
        manifest = json_strict(zip_bytes(z,"H26-MAP-FACTORY-002-MANIFEST.json",4894,MANIFEST))
        need(manifest["release"] == "NO_GO" and manifest["mp0_sha256"] == SOURCE
             and manifest["exact_source_sha256"] == OSM
             and manifest["native_accepted"] is False and manifest["installable"] is False
             and set(manifest["resources"]) == TYPES, "archive release/scope")
        resource = {}
        for name,row in sorted(manifest["resources"].items()):
            need(row["bound_to_mp0_sha256"] == SOURCE
                 and row["file"].startswith("disabled/") and row["file"].count("/") == 1,
                 "old resource binding or confined archive name changed")
            blob = zip_bytes(z,row["file"],row["bytes"],row["sha256"])
            if name == "MP0":
                need(digest(blob) == SOURCE, "archived MP0 differs from Git anchor")
            resource[name] = {"bytes":len(blob), "sha256":digest(blob)}
        cross = zip_bytes(z, "private/FINAL-CROSSWALK.private.json", 11_000_729,
                          manifest["rebound_crosswalk_sha256"])
        prov = zip_bytes(z, "private/S5-PROVENANCE.NON_DRIVABLE.private.json", 13_407_770,
                          PROVENANCE)
        old_proof = zip_bytes(z,"proof/READBACK.json",2112,manifest["independent_readback_sha256"])
        old_bind = zip_bytes(z,"proof/RESOURCE-REBIND.json",2703,manifest["address_audit_sha256"])
    return manifest, resource, cross, prov, old_proof, old_bind


def audit_rebind(path, parsed, new_blob):
    rows, catalogue, order, word_rows = parsed
    m, resource, cross_raw, prov_raw, old_proof, old_bind = archive_inputs(path)
    cross = json_strict(cross_raw)
    provenance = json_strict(prov_raw)
    need(cross_raw == canon(cross)+b"\n" and prov_raw == canon(provenance)+b"\n",
         "noncanonical private baseline evidence")
    summary = cross["summary"]
    records = cross["records"]
    value = digest(canon(records))
    need(len(records) == summary["logical_edges"] == 114653
         and value == summary["records_sha256"] == m["unchanged_crosswalk_records_sha256"] == RECORDS
         and summary["mp0_sha256"] == SOURCE and summary["source_sha256"] == OSM
         and summary["release"] == "NO_GO" and summary["address_inference"] is False,
         "private logical source graph lineage")
    oldp = json_strict(old_proof)
    oldb = json_strict(old_bind)
    need(oldp["unknown_native_acceptance"] is True and oldp["output_mp0_sha256"] == SOURCE
         and oldb["bound_to_mp0_sha256"] == SOURCE and oldb["native_search_verified"] is False
         and oldb["bound_crosswalk_sha256"] == digest(cross_raw), "proof lineage or native-claim drift")

    words = {(a,b):w for a,b,w in word_rows}
    seen, logical, source_heads = set(), set(), {}
    reciprocal, logical_names, paired_names = 0, 0, 0
    for way, ordinal, a, b, direction, h0, h1, copies in records:
        source_pair = (way, ordinal)
        need(source_pair not in logical and a != b and direction is (a < b), "source occurrence alias")
        logical.add(source_pair)
        houses = tuple(map(tuple,(h0,h1)))
        for node,(p,j) in zip(sorted((a,b)),houses,strict=True):
            need(0 <= p < len(rows) and j in rows[p].heads
                 and source_heads.setdefault((p,j),node) == node, "wrong S4 source identity")
        home = {p for p,j in houses}
        need({cp[0] for cp in copies} == home and len(copies) == len(home), "missing reciprocal owner")
        if len(copies) == 2:
            reciprocal += 1
        names = set()
        flags = set()
        for p,k,e0,e1 in copies:
            key = (p,k)
            need(key in words and key not in seen, "physical crosswalk collision")
            seen.add(key)
            actual_flags, detail, ends, word = rows[p].edge[k]
            need(ends == (tuple(e0),tuple(e1)), "wire/crosswalk endpoint mismatch")
            for (foreign,slot),(r,j) in zip(ends,houses,strict=True):
                need(foreign is (r != p) and
                     (rows[p].foreign[slot] == rows[r].position[j] if foreign else slot == j),
                     "unresolved foreign S2 or local S4 target")
            names.add(rows[p].street.get(k))
            flags.add((actual_flags & ~0x3000,detail,word))
        need(len(names) == len(flags) == 1, "reciprocal attributes, name, or metric differ")
        if next(iter(names)) is not None:
            logical_names += 1
            paired_names += len(copies) == 2
    pvalues = {(r[0],r[1]):r[3] for r in provenance["rows"]}
    counts = {"logical_s5":len(logical),"physical_s5":len(seen),
              "source_heads":len(source_heads),"reciprocal_pairs":reciprocal,
              "logical_s7":logical_names,"reciprocal_s7":paired_names,
              "physical_s7":sum(len(row.street) for row in rows),"parcels":len(rows)}
    need(counts == oldp["counts"] and len(source_heads) == sum(len(p.heads) for p in rows)
         and len(set(source_heads.values())) == len(source_heads)
         and seen == words.keys() == pvalues.keys() and pvalues == words
         and len(pvalues) == len(provenance["rows"]), "source coverage or S5 provenance/value mismatch")
    prows_sha = digest(canon(provenance["rows"]))
    need(provenance["mp0_sha256"] == SOURCE and provenance["source_sha256"] == OSM
         and provenance["rows_sha256"] == m["metrics_provenance_rows_sha256"] == prows_sha
         and provenance["release"] == "NO_GO" and provenance["drivable"] is False
         and provenance["installable"] is False, "invalid private provenance commitments")
    key = (80,24)
    need(words[key] == 60 and rows[key[0]].street[key[1]] == 1106, "Kosmichna continuity")
    new_pin = digest(new_blob)
    rebound = canon({"records": records, "summary": dict(summary,mp0_sha256=new_pin)})+b"\n"
    metric = canon(dict(provenance,mp0_sha256=new_pin))+b"\n"
    binds = {}
    for k,x in resource.items():
        binds[k] = dict(x, source_member_sha256=x["sha256"],
                        offline_graph_candidate_sha256=new_pin,
                        only_inherits_previous_wire_relationships=True)
    binds["MP0"].update(bytes=len(new_blob),sha256=new_pin)
    report = {"schema":"mf005-detached-offline-dependency-binding-v1",
              "release":"NO_GO", "ready_to_bind_as_native_resource":False,
              "source_manifest_sha256":MANIFEST, "exact_source_archive_sha256":ARCHIVE,
              "source_mp0_sha256":SOURCE, "candidate_mp0_sha256":new_pin,
              "source_crosswalk_sha256":digest(cross_raw), "detached_crosswalk_sha256":digest(rebound),
              "source_provenance_sha256":digest(prov_raw), "detached_provenance_sha256":digest(metric),
              "unchanged_logical_records_sha256":value, "unchanged_provenance_rows_sha256":prows_sha,
              "counts":counts, "frozen_rd_domain":RD,
              "observed_kosmichna":{"p":80,"s5":24,"rd":1106,"word":60},
              "absent_from_this_detached_inventory":["ABC","ZONE.CFG","PDX","IOF","IL"],
              "does_not_reissue_mf004_or_mf005_fea":True,
              "resource_rows":binds}
    files = {"FINAL-CROSSWALK.private.json": rebound,
             "S5-PROVENANCE.NON_DRIVABLE.private.json":metric}
    return report,files


def audit(before, a, b, archive=None):
    need(a == b, "separately produced MP0 bytes differ")
    delta = exact_delta(before,a)
    first,second = parse_wire(before),parse_wire(a)
    need(first[1:] == second[1:] and [p.raw_hash for p in first[0]] == [p.raw_hash for p in second[0]],
         "physical order, catalogue, stream or exact word did not match")
    mags = Counter(r[2] for r in second[3])
    receipt = {"schema":"mf005-independent-full-mp0-readback-v1", "base_commit":BASE,
               "release":"NO_GO", "installable":False,"drivable":False,"native_accepted":False,
               "native_file_open_tested":False,"native_registration_tested":False,"iso_created":False,
               "compiler_or_writer_imported":False,"metric_formula_recomputed":False,
               "complete_two_output_files_equal":True,"source_mp0_sha256":SOURCE,
               "candidate_mp0_sha256":CANDIDATE,"candidate_bytes":len(a),"changed_file_offsets":delta,
               "plus32_plus48_blank":True,"preserved_post94_sha256":digest(a[94:]),
               "catalogue_and_stream_order_equal":True,
               "catalogue_sha256":digest(a[114:114+82*28]),
               "decoded_parcels":len(second[0]), "unchanged_parcels":len(second[0]),
               "decoded_parcel_hash_list_sha256":digest(canon([p.raw_hash for p in second[0]])),
               "physical_s5_words_sha256":digest(canon(second[3])),
               "physical_s5_words":sum(mags.values()), "physical_s7":sum(len(r.street) for r in second[0]),
               "metric_range":[min(mags),max(mags)],"words_2":mags[2],"words_3":mags[3],
               "dependency_binding":None}
    files = None
    if archive is not None:
        receipt["dependency_binding"],files = audit_rebind(archive,second,a)
    return receipt,files


def write_private(directory, files):
    need(directory.name.endswith(".NON_DRIVABLE") and directory.parent.is_dir()
         and not directory.parent.is_symlink(), "expected new unpublishable .NON_DRIVABLE private directory")
    directory.mkdir(mode=0o700)
    for name,data in sorted(files.items()):
        with os.fdopen(os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as fh:
            if fh.write(data) != len(data):
                raise OSError("short private metadata write")
            fh.flush()
            os.fsync(fh.fileno())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for item in ("source","first","second"):
        p.add_argument("--"+item,type=Path,required=True)
    p.add_argument("--archive",type=Path)
    p.add_argument("--private-output",type=Path)
    a = p.parse_args()
    need(a.private_output is None or a.archive is not None, "private output requires the exact MF002 archive")
    raw, src = regular(a.source, SIZE)
    first, ai = regular(a.first, SIZE)
    second, bi = regular(a.second, SIZE)
    need(len({src,ai,bi}) == 3 and a.first.parent.resolve() != a.second.parent.resolve(),
         "output directories and physical files must be distinct")
    report,files = audit(raw,first,second,a.archive)
    if a.private_output is not None:
        write_private(a.private_output,files)
    print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False))


if __name__ == "__main__":
    main()
