"""Read-only optical topology for eight SHA-pinned data ISO originals.

No mounting, no media writing/mastering, no firmware execution, and no
substitution of optical TOC, provider, or registration results. Path tables
are verified independently of directory records. Content hashes verify
input bytes; they are not asserted to be Siemens runtime checksums.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import stat

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
BLOCK = 2048
PINS = {
    "7178": "6018955b273fb83966e38937f7b5eb84c37072b5e16fb21f62c5335774800811",
    "7182": "7e12d7e15ea10bcd82391eb4367f0e6a9861cdc200557c8d80fa099fdae83a28",
    "7183": "f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6",
    "7184": "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd",
    "7185": "ac013b7717698b96147b6c339ef7d75ae61738be0d366a5bd9baf5f8f22ab119",
    "7186": "58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c",
    "7187": "9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7",
    "7188": "295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb",
}
RESOURCE_ROLES = frozenset(
    "MP0 FEA ABC AFF ASC CL CNY CT CTY IL IOF MG1 MG2 MG3 PDX PTI PTP RD RL RT STT TYP ZONE.CFG".split()
)
JOLIET = {b"%/@": 1, b"%/C": 2, b"%/E": 3}
ASCII_COMPONENT = re.compile(r"[A-Za-z0-9_.$~\-]{1,192}")
BNL_CONTROL = {
    "offset_in_member": 18_686_688,
    "expected_extent_lba": 68_685,
    "bytes": 12_740,
    "sha256": "eeb1718fa726253866a3f5d50b7ce999b9bcfd2f02fd978053ecf6a24126dc2c",
}
CHUNK = 2 * 1024 * 1024
# Archive/mastering observation only. Never generate this sector or infer
# that native software consumes it.
POWERISO_PAD = b"POWERISO " + bytes(BLOCK - 9)


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(blob):
    return sha256(blob).hexdigest()


def canonical_hash(obj):
    return digest(json.dumps(obj, ensure_ascii=True, allow_nan=False,
                             sort_keys=True, separators=(",", ":")).encode())


def int_field(data, pos, size, endian):
    need(0 <= pos <= len(data) - size, "truncated numeric field")
    return int.from_bytes(data[pos:pos + size], endian)


def both(data, pos, width):
    le = int_field(data, pos, width, "little")
    be = int_field(data, pos + width, width, "big")
    need(le == be, "ISO both-endian replicas disagree")
    return le


def roundup(size):
    return (size + BLOCK - 1) // BLOCK


@dataclass(frozen=True, order=True)
class Extent:
    lba: int
    size: int

    @property
    def offset(self):
        return self.lba * BLOCK

    @property
    def end(self):
        return self.lba + roundup(self.size)


@dataclass(frozen=True)
class Record:
    name: bytes
    extent: Extent
    is_dir: bool
    flags: int
    system_use_size: int


class Reader:
    def __init__(self, file, size):
        self.file = file
        self.size = size

    def seek(self, pos, count):
        need(0 <= pos <= self.size and 0 <= count <= self.size - pos,
             "extent outside image")
        self.file.seek(pos)

    def at(self, pos, count):
        self.seek(pos, count)
        b = self.file.read(count)
        need(len(b) == count, "short image read")
        return b

    def chunks(self, pos, count):
        self.seek(pos, count)
        remaining = count
        while remaining:
            n = min(CHUNK, remaining)
            b = self.file.read(n)
            need(len(b) == n, "short image read")
            remaining -= n
            yield b

    def hashed(self, pos, count):
        h = sha256()
        for b in self.chunks(pos, count):
            h.update(b)
        return h.hexdigest()


def path_component(raw, encoding, is_dir):
    need(raw not in (b"\0", b"\1"), "relative directory reference not a name")
    need(encoding == "ascii" or len(raw) % 2 == 0, "odd Unicode filename bytes")
    label = raw.decode(encoding)
    version = None
    if ";" in label:
        label, version = label.rsplit(";", 1)
        need(not is_dir and version == "1", "unexpected file version")
    # Scope deliberately restricted to these pinned editions. A trailing
    # no-extension dot in a PVD filename is a representation, not an alias.
    if not is_dir and label.endswith("."):
        label = label[:-1]
    need(ASCII_COMPONENT.fullmatch(label) is not None and label not in (".", ".."),
         "unreviewed/ambiguous filename profile")
    return label.upper(), version


def dir_record(record, declared_blocks):
    need(34 <= len(record) <= 255 and record[0] == len(record), "directory record size")
    count = record[32]
    boundary = 33 + count
    need(count > 0 and boundary <= len(record), "truncated file identifier")
    if count % 2 == 0:
        need(boundary < len(record) and record[boundary] == 0,
             "missing zero directory identifier pad")
        boundary += 1
    need(record[1] == 0 and record[26:28] == b"\0\0" and not record[25] & 0x80,
         "extended attributes, interleave, or multi-extent unsupported")
    need(both(record, 28, 2) == 1, "unexpected directory volume sequence")
    extent = Extent(both(record, 2, 4), both(record, 10, 4))
    directory = bool(record[25] & 2)
    need(0 < extent.lba < declared_blocks and extent.end <= declared_blocks,
         "directory record extent outside declared volume")
    need(not directory or 0 < extent.size <= 1_048_576, "unreviewed directory length")
    return Record(record[33:33 + count], extent, directory, record[25], len(record) - boundary)


def read_dir(reader, extent, declared_blocks):
    data = reader.at(extent.offset, extent.size)
    rows = []
    i = 0
    while i < len(data):
        n = data[i]
        sector_end = min(len(data), (i // BLOCK + 1) * BLOCK)
        if n == 0:
            need(not any(data[i:sector_end]), "nonzero record-padding bytes")
            i = sector_end
            continue
        need(i + n <= sector_end, "directory record crosses logical sector")
        rows.append(dir_record(data[i:i + n], declared_blocks))
        i += n
    need(len(rows) >= 2 and rows[0].name == b"\0" and rows[1].name == b"\1",
         "missing self/parent directory references")
    need(all(r.name not in (b"\0", b"\1") for r in rows[2:]),
         "duplicate self/parent references")
    return rows


def path_table(raw, endian, encoding, declared_blocks):
    pos = 0
    table = []
    seen = set()
    while pos < len(raw):
        need(pos + 8 <= len(raw), "truncated path entry")
        n = raw[pos]
        end = pos + 8 + n
        need(n > 0 and end + (n % 2) <= len(raw), "truncated path table identifier")
        need(raw[pos + 1] == 0 and (n % 2 == 0 or raw[end] == 0),
             "unreviewed path table xattr or padding")
        lba = int_field(raw, pos + 2, 4, endian)
        parent = int_field(raw, pos + 6, 2, endian)
        label = raw[pos + 8:end]
        need(0 < lba < declared_blocks, "path table LBA outside declared volume")
        if not table:
            need(label == b"\0" and parent == 1, "malformed root path entry")
            path = ()
        else:
            need(1 <= parent <= len(table), "path table parent index not earlier")
            normal, _ = path_component(label, encoding, True)
            path = table[parent - 1][0] + (normal,)
        need(path not in seen and len(table) < 4096 and len(path) <= 16,
             "ambiguous or unreviewed path table")
        seen.add(path)
        table.append((path, lba, parent, label))
        pos = end + (n % 2)
    need(table, "empty path table")
    return table


def validate_path_trees(path_records, dirs):
    got = {p: x for p, x, _, _ in path_records}
    expected = {p: e.lba for p, e in dirs.items()}
    need(got == expected, "path table and directory traversal disagree")


def descriptors(reader):
    out = []
    for lba in range(16, min(64, reader.size // BLOCK)):
        q = reader.at(lba * BLOCK, BLOCK)
        typ = q[0]
        need(q[1:7] == b"CD001\x01", "unrecognized volume descriptor")
        need(typ in (0, 1, 2, 255), "unreviewed descriptor type")
        out.append((lba, typ, q))
        if typ == 255:
            return out
    raise ValueError("descriptor terminator not found")


def walk_namespace(reader, row, descriptor_lba, kind):
    encoding = "ascii" if kind == "PVD" else "utf-16-be"
    joliet = None if kind == "PVD" else JOLIET.get(row[88:91])
    need(kind == "PVD" or joliet, "unknown supplementary namespace")
    volume = both(row, 80, 4)
    need(both(row, 128, 2) == BLOCK and volume * BLOCK <= reader.size,
         "logical block or declared volume mismatch")
    need(both(row, 120, 2) == both(row, 124, 2) == 1 and row[881] == 1,
         "unreviewed volume set sequence or structure version")
    root = dir_record(row[156:156 + row[156]], volume)
    need(root.name == b"\0" and root.is_dir, "wrong PVD/SVD root reference")
    n = both(row, 132, 4)
    need(9 <= n <= 1_048_576, "unreviewed path table size")
    copies, table_meta, file_meta = [], {}, []
    for path_role, offset, endian, mandatory in (
        ("L", 140, "little", True), ("optional_L", 144, "little", False),
        ("M", 148, "big", True), ("optional_M", 152, "big", False),
    ):
        start = int_field(row, offset, 4, endian)
        if not start:
            need(not mandatory, "missing Type L/M path table")
            continue
        size = Extent(start, n)
        need(16 <= start and size.end <= volume, "path table outside declared volume")
        raw = reader.at(size.offset, size.size)
        copies.append((path_role, path_table(raw, endian, encoding, volume)))
        table_meta[path_role] = {"lba": start, "bytes": n, "sha256": digest(raw)}
        file_meta.append((kind + ":" + path_role, start, size.end))
    canonical = copies[0][1]
    need(all(t == canonical for _, t in copies), "Type L/M or optional path table differs")

    directories, files = {(): root.extent}, {}
    walked, visited_lba = set(), set()
    backlog = [()]
    name_versions, dir_flags, file_flags, system_use = Counter(), Counter(), Counter(), Counter()
    all_records = 0
    while backlog:
        path = backlog.pop()
        e = directories[path]
        need(path not in walked and e.lba not in visited_lba, "directory is cyclic/aliased")
        walked.add(path)
        visited_lba.add(e.lba)
        all_rows = read_dir(reader, e, volume)
        own, parent = all_rows[:2]
        need(own.is_dir and parent.is_dir and own.extent == e
             and parent.extent == directories[path[:-1]], "mismatched self/parent reference")
        file_meta.append((kind + ":directory", e.lba, e.end))
        all_records += len(all_rows)
        for raw in all_rows[2:]:
            part, ver = path_component(raw.name, encoding, raw.is_dir)
            child = path + (part,)
            need(child not in directories and child not in files and len(child) <= 16,
                 "duplicate/unreviewed canonical path")
            name_versions["v1" if ver else "no_version"] += not raw.is_dir
            system_use[str(raw.system_use_size)] += 1
            if raw.is_dir:
                directories[child] = raw.extent
                dir_flags[str(raw.flags)] += 1
                need(len(directories) <= 4096, "unreviewed directory count")
                backlog.append(child)
            else:
                files[child] = raw.extent
                file_flags[str(raw.flags)] += 1
                need(len(files) <= 65536, "unreviewed file count")
    validate_path_trees(canonical, directories)
    summary = {
        "descriptor_lba": descriptor_lba, "joliet_level": joliet,
        "volume_space_logical_sectors": volume,
        "root_directory_lba": root.extent.lba,
        "path_tables": table_meta, "path_records": len(canonical),
        "path_tables_match_directory_lbas": True, "directory_records": all_records,
        "directories_including_root": len(directories), "files": len(files),
        "files_with_version_1": name_versions["v1"], "files_without_version": name_versions["no_version"],
        "directory_flags_histogram": dict(sorted(dir_flags.items())),
        "file_flags_histogram": dict(sorted(file_flags.items())),
        "system_use_size_histogram": dict(sorted(system_use.items())),
    }
    return summary, files, file_meta


def interval_audit(intervals, volume):
    previous_end = 0
    holes = []
    classes = Counter()
    for role, start, end in sorted(intervals, key=lambda x: (x[1], x[2], x[0])):
        need(0 <= start < end <= volume, "invalid allocated sector interval")
        need(previous_end <= start, "unexpected physical overlap between claimed intervals")
        if start > previous_end:
            holes.append((previous_end, start))
        previous_end = end
        classes[role] += end - start
    if previous_end < volume:
        holes.append((previous_end, volume))
    need(sum(classes.values()) + sum(end - start for start, end in holes) == volume,
         "invalid volume accounting")
    return holes, dict(sorted(classes.items()))


def region_roles(files):
    db = {}
    for p, extent in files.items():
        if len(p) != 2 or p[0] != "DB":
            continue
        role = "ZONE.CFG" if p[1] == "ZONE.CFG" else p[1].rsplit(".", 1)[-1]
        need(role in RESOURCE_ROLES and role not in db and extent.size > 0,
             "unknown/duplicated/empty DB resource")
        db[role] = p, extent
    need(set(db) == RESOURCE_ROLES, "DB resource inventory differs from pinned corpus")
    return db


def offset_witness(reader, extent, want):
    off, n = want["offset_in_member"], want["bytes"]
    need(extent.lba == want["expected_extent_lba"]
         and 0 < off <= extent.size - n, "control does not belong to pinned MP0 extent")
    start = extent.offset + off
    control = reader.at(start, n)
    need(digest(control) == want["sha256"], "wrong bytes at exact MP0 control range")
    adjacent = reader.at(start - 1, n)
    need(digest(adjacent) != want["sha256"], "one-byte prior range unexpectedly matched")
    return {
        "member_lba": extent.lba, "relative_offset": off, "bytes": n,
        "first_lba": start // BLOCK, "last_lba": (start + n - 1) // BLOCK,
        "sha256": want["sha256"], "one_byte_prior_same_length_rejected": True,
        "native_or_physical_drive_read": False,
    }


def all_zero(reader, start, size):
    return all(not b.strip(b"\0") for b in reader.chunks(start, size))


def describe_nonzero_gap(reader, start, end):
    sectors = end - start
    size = sectors * BLOCK
    if all_zero(reader, start * BLOCK, size):
        return None
    poweriso_pad_only = sectors == 1 and reader.at(start * BLOCK, BLOCK) == POWERISO_PAD
    return {"start": start, "sectors": sectors, "sha256": reader.hashed(start * BLOCK, size),
            "matches_poweriso_text_followed_only_by_zero_padding": poweriso_pad_only}


def audit_image(path, edition):
    need(edition in PINS, "original ID not whitelisted")
    need(stat.S_ISREG(path.lstat().st_mode), "image must be regular and not a symbolic link")
    total = path.stat().st_size
    need(total >= 20 * BLOCK and total % BLOCK == 0, "not a complete logical sector file")
    with path.open("rb") as f:
        observed = file_digest(f, "sha256").hexdigest()
        need(observed == PINS[edition], "image does not match requested original pin")
        r = Reader(f, total)
        sequence = descriptors(r)
        namespaces = {}
        for lba, typ, d in sequence:
            if typ not in (1, 2):
                continue
            key = "PVD" if typ == 1 else "Joliet"
            need(key not in namespaces, "unexpected repeated namespace")
            namespaces[key] = walk_namespace(r, d, lba, key)
        need(set(namespaces) == {"PVD", "Joliet"}, "missing primary or supplementary namespace")
        pvd, jol = namespaces["PVD"], namespaces["Joliet"]
        need(pvd[1] == jol[1], "canonical file extents differ between namespaces")
        volume = pvd[0]["volume_space_logical_sectors"]
        need(volume == jol[0]["volume_space_logical_sectors"], "namespace volume sizes differ")
        files = pvd[1]
        db = region_roles(files)
        intervals = ([("system_area", 0, 16), ("volume_descriptors", 16, sequence[-1][0] + 1)]
                     + pvd[2] + jol[2])
        members, data_padding_nonzero = {}, 0
        for p, e in sorted(files.items()):
            key = "/".join(p)
            if e.size:
                intervals.append(("file_data", e.lba, e.end))
            chip = r.at(e.offset, min(4, e.size)) if e.size else b""
            members[key] = {
                "lba": e.lba, "bytes": e.size, "sha256": r.hashed(e.offset, e.size),
                "envelope": "ZIP1" if chip == b"zip\x01" else "DIRECT",
            }
            pad = e.end * BLOCK - (e.offset + e.size)
            if pad and not all_zero(r, e.offset + e.size, pad):
                data_padding_nonzero += 1
        need("CDROM.TOC" in members and members["CDROM.TOC"]["bytes"] > 0,
             "expected root CDROM.TOC file not found")
        holes, interval_classes = interval_audit(intervals, volume)
        gaps_with_data, all_gap_sectors = [], 0
        for start, stop in holes:
            all_gap_sectors += stop - start
            gap = describe_nonzero_gap(r, start, stop)
            if gap is not None:
                gaps_with_data.append(gap)
        trailing = total // BLOCK - volume
        top_names = [p for p in sorted(files) if p[:1] != ("DB",)]
        result = {
            "image_sha256": observed, "image_bytes": total, "declared_volume_sectors": volume,
            "descriptors": [{"lba": lba, "type": typ} for lba, typ, _ in sequence],
            "boot_record_observed": any(typ == 0 for _, typ, _ in sequence),
            "namespaces": {name: val[0] for name, val in sorted(namespaces.items())},
            "same_canonical_file_extents_both_namespaces": True,
            "file_inode_or_drive_discovery_not_observed": True,
            "directory_counts": {"all_files": len(files), "db_resources": len(db),
                                 "other_files": len(top_names)},
            "root_cdrom_toc_file": members["CDROM.TOC"],
            "resource_order_ascending_lba": [k for k, _ in sorted(db.items(), key=lambda row: row[1][1].lba)],
            "db_role_extents": {role: members["/".join(p)] for role, (p, _) in sorted(db.items())},
            "non_db_path_sha256": canonical_hash(["/".join(p) for p in top_names]),
            "all_member_path_extent_sha256": canonical_hash(members),
            "physical_layout": {
                "allocated_sector_classes": interval_classes,
                "unreferenced_runs_inside_declared_volume": [[start, end - start] for start, end in holes],
                "unreferenced_sectors_inside_volume": all_gap_sectors,
                "unreferenced_runs_containing_nonzero_bytes": gaps_with_data,
                "post_volume_trailing_sectors": trailing,
                "post_volume_trailing_all_zero": all_zero(r, volume * BLOCK, trailing * BLOCK),
                "member_padding_nonzero_files": data_padding_nonzero,
                "system_area_all_zero": all_zero(r, 0, 16 * BLOCK),
            },
        }
        if edition == "7184":
            result["independent_host_controlled_mp0_range"] = offset_witness(r, db["MP0"][1], BNL_CONTROL)
        return result


def parse_inputs(items):
    inputs = {}
    for arg in items:
        ed, sep, path = arg.partition("=")
        need(sep and ed in PINS and path and ed not in inputs, "bad/duplicate/unknown original ID")
        inputs[ed] = Path(path)
    need(inputs, "no originals")
    return dict(sorted(inputs.items()))


def run(inputs):
    editions = {ed: audit_image(p, ed) for ed, p in inputs.items()}
    d = list(editions.values())
    groups = Counter(tuple(x["resource_order_ascending_lba"]) for x in d)
    namespace_profile = {
        key: sorted({x["namespaces"][key]["directories_including_root"] for x in d})
        for key in ("PVD", "Joliet")
    }
    return {
        "schema": "omega-map-factory-005-original-media-topology-v1",
        "base_commit": BASE, "release": "NO_GO", "originals": editions,
        "metadata_only_host_analysis": True, "native_services_executed": False,
        "no_image_write_mount_or_launch": True,
        "complete_eight_edition_corpus": set(inputs) == set(PINS),
        "profile_summary": {
            "directory_count_values_by_namespace": namespace_profile,
            "resource_physical_order_multiplicities": sorted(groups.values(), reverse=True),
            "different_sha_images": len({x["image_sha256"] for x in d}),
            "boot_record_edition_count": sum(x["boot_record_observed"] for x in d),
            "poweriso_padded_text_gap_edition_count": sum(
                any(run["matches_poweriso_text_followed_only_by_zero_padding"]
                    for run in x["physical_layout"]["unreferenced_runs_containing_nonzero_bytes"]) for x in d),
            "trailing_sector_counts": sorted({x["physical_layout"]["post_volume_trailing_sectors"] for x in d}),
            "all_images_exclusively_one_data_session_not_inferred": True,
            "live_sector_addressing_not_inferred": True,
        },
        "limitations": [
            "Logical 2048-byte-sector image only; actual ATAPI TOC, sessions, raw sectors, and drive signals not observable.",
            "A matching path, extent, layout, data hash, or host read is not native registration or compatible mastering.",
            "Unknown descriptor/layout variants outside these pinned files are not generalized.",
        ],
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("original", metavar="CDID=ISO", nargs="+")
    args = cli.parse_args()
    print(json.dumps(run(parse_inputs(args.original)), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
