"""Read-only exact sector accounting on the pinned original BeNeLux ISO."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

SECTOR = 2048
PIN = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
SCHEMA = "omega008-pinned-original-media-intervals-v1"


def expect(ok, msg):
    if not ok:
        raise ValueError(msg)


def number(data, off, size, order):
    part = data[off:off+size]
    expect(len(part) == size, "truncated numeric field")
    return int.from_bytes(part, order)


def both(data, off, size=4):
    left = number(data, off, size, "little")
    right = number(data, off+size, size, "big")
    expect(left == right, "conflicting endian mirrors")
    return left


def sectors(nbytes):
    return (nbytes + SECTOR - 1) // SECTOR


def read_at(f, lba, nbytes):
    f.seek(lba * SECTOR)
    b = f.read(nbytes)
    expect(len(b) == nbytes, "short image read")
    return b


def name_decode(raw, codec):
    s = raw.decode(codec)
    expect(s not in ("", ".", "..") and not any(x in s for x in "/\\\0"), "unsupported path component")
    return s


def path_table(data, order, codec, volume):
    at, rows, found = 0, [], set()
    while at < len(data):
        expect(len(data) - at >= 8, "truncated path table record")
        count, xattr = data[at:at+2]
        end = at + 8 + count + (count % 2)
        expect(count > 0 and end <= len(data) and xattr == 0, "unsupported path-table length or attribute")
        name = data[at+8:at+8+count]
        expect(not any(data[at+8+count:end]), "nonzero path-table pad")
        lba = number(data, at+2, 4, order)
        parent = number(data, at+6, 2, order)
        expect(0 < lba < volume, "path-table directory LBA outside volume")
        if not rows:
            expect(name == b"\0" and parent == 1, "invalid path-table root")
            path = ""
        else:
            expect(1 <= parent <= len(rows), "forward or invalid path-table parent")
            path = rows[parent-1][0] + "/" + name_decode(name, codec)
        expect(path not in found, "duplicate path-table directory")
        found.add(path)
        rows.append((path, lba, parent))
        at = end
    expect(bool(rows), "empty path table")
    return rows


def dir_record(data, volume):
    expect(len(data) >= 34 and data[0] == len(data), "invalid directory record size")
    expect(data[1] == 0 and data[26:28] == b"\0\0" and not (data[25] & 0x80),
           "unsupported extended, interleaved, or multi-extent record")
    expect(both(data, 28, 2) == 1, "unsupported volume sequence")
    lba, size = both(data, 2), both(data, 10)
    nbytes = data[32]
    expect(1 <= nbytes <= len(data)-33, "invalid directory record name length")
    expect(0 <= lba < volume and lba + sectors(size) <= volume, "record extent outside volume")
    return data[33:33+nbytes], lba, size, bool(data[25] & 2)


def walk(f, descriptor, volume, codec):
    name, root, size, root_is_dir = dir_record(descriptor[156:190], volume)
    expect(root_is_dir and name == b"\0", "invalid volume root record")
    dirs, files, seen = {}, {}, set()
    todo = [("", root, size, root)]
    while todo:
        branch, lba, length, parent_lba = todo.pop()
        expect(branch.count("/") <= 10 and 0 < length <= 1 << 20
               and lba not in seen, "cycle or unsupported directory size")
        seen.add(lba)
        dirs[branch] = (lba, length)
        data = read_at(f, lba, length)
        special = set()
        members = set()
        at = 0
        while at < length:
            n = data[at]
            limit = min(length, ((at // SECTOR)+1)*SECTOR)
            if n == 0:
                expect(not any(data[at:limit]), "nonzero directory sector pad")
                at = limit
                continue
            expect(at + n <= limit, "directory record crosses a sector")
            raw, x, y, is_dir = dir_record(data[at:at+n], volume)
            at += n
            if raw in (b"\0", b"\1"):
                expect(is_dir and raw not in special and x == (lba if raw == b"\0" else parent_lba),
                       "invalid self/parent directory entry")
                special.add(raw)
                continue
            leaf = name_decode(raw, codec)
            if not is_dir:
                leaf = leaf.split(";", 1)[0]
                expect(bool(leaf), "empty filename")
            path = branch + "/" + leaf
            expect(path not in members, "duplicate record name")
            members.add(path)
            if is_dir:
                todo.append((path, x, y, lba))
            else:
                files[path] = (x, y)
        expect(special == {b"\0", b"\1"}, "missing self/parent records")
    return dirs, files


def validate_paths(f, desc, volume, codec, dirs):
    size = both(desc, 132)
    expect(0 < size <= 1 << 20, "unsupported path-table size")
    copies, tables, spans = [], [], []
    for off, order, required, label in ((140, "little", True, "L"), (144, "little", False, "L_optional"),
                                        (148, "big", True, "M"), (152, "big", False, "M_optional")):
        first = number(desc, off, 4, order)
        if not first and not required:
            continue
        expect(first >= 19 and first + sectors(size) <= volume, "path-table extent outside permitted volume")
        data = read_at(f, first, sectors(size)*SECTOR)
        expect(not any(data[size:]), "nonzero path table sector pad")
        copies.append(path_table(data[:size], order, codec, volume))
        tables.append(dict(copy=label, start_sector=first, sectors=sectors(size), path_table_bytes=size))
        spans.append((first, first+sectors(size), "path_tables"))
    expect(all(c == copies[0] for c in copies[1:]), "L/M path table copies disagree")
    expect({name: lba for name, lba, _ in copies[0]} == {k: v[0] for k, v in dirs.items()},
           "path-table and directory walk disagree")
    return tables, spans


def account(volume, intervals):
    """Return exact disjoint interval sizes and gaps; reject overlapping extents."""
    at, counts, gaps = 0, Counter(), []
    seen = set()
    for start, end, kind in sorted(intervals):
        expect((start, end, kind) not in seen, "duplicate occupancy interval")
        seen.add((start, end, kind))
        expect(0 <= start < end <= volume, "invalid occupancy interval")
        expect(start >= at, "overlapping occupancy intervals")
        if start > at:
            gaps.append((at, start))
        counts[kind] += end - start
        at = end
    if at < volume:
        gaps.append((at, volume))
    counts["unassigned"] = sum(b - a for a, b in gaps)
    expect(sum(counts.values()) == volume, "occupancy sum mismatch")
    return dict(counts), gaps


def scan(path: Path):
    expect(path.is_file() and not path.is_symlink(), "requires the pinned original regular image")
    with path.open("rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
        expect(sha == PIN, "source rejected: only exact original CD_7184 BeNeLux authorized")
        p, j, term = [read_at(f, lba, SECTOR) for lba in (16, 17, 18)]
        for d, b in zip((p, j, term), (1, 2, 255), strict=True):
            expect(d[:7] == bytes((b,)) + b"CD001\x01", "unexpected original descriptor set")
        expect(j[88:91] == b"%/E", "expected Joliet level 3 escape sequence")
        volume = both(p, 80)
        expect(volume == both(j, 80) and both(p, 128, 2) == both(j, 128, 2) == SECTOR
               and path.stat().st_size == volume*SECTOR, "inconsistent exact volume capacity")
        pd, pf = walk(f, p, volume, "ascii")
        jd, jf = walk(f, j, volume, "utf-16-be")
        ppaths, pi = validate_paths(f, p, volume, "ascii", pd)
        jpaths, ji = validate_paths(f, j, volume, "utf-16-be", jd)
        primary_extents = Counter(pf.values())
        joliet_extents = Counter(jf.values())
        expect(primary_extents == joliet_extents, "Primary and Joliet file extents differ")
        intervals = [(0, 16, "reserved_system_area"), (16, 19, "volume_descriptors")] + pi + ji
        intervals += [(lba, lba+sectors(n), "primary_directories") for lba, n in pd.values()]
        intervals += [(lba, lba+sectors(n), "joliet_directories") for lba, n in jd.values()]
        # Files can have two directory names on the same exact extent. Each physical extent is counted once.
        intervals += [(lba, lba+sectors(n), "shared_file_payload") for lba, n in primary_extents if n]
        counts, gaps = account(volume, intervals)
        evidence = []
        for start, end in gaps:
            expect(end - start <= 8192, "unexpectedly large unassigned region")
            b = read_at(f, start, (end-start)*SECTOR)
            evidence.append({"start_sector": start, "end_exclusive_sector": end,
                             "sectors": end-start, "all_zero": not any(b),
                             "nonzero_octets": sum(v != 0 for v in b),
                             "matches_poweriso_text_then_zeros": b == b"POWERISO " + bytes(len(b)-9),
                             "sha256": hashlib.sha256(b).hexdigest()})
        f.seek(0)
        expect(hashlib.file_digest(f, "sha256").hexdigest() == sha, "source bytes changed during read-only audit")
    return {"schema": SCHEMA, "source_sha256_before_and_after": sha, "volume_sectors": volume,
            "sector_bytes": SECTOR, "non_payload_sectors": volume-counts["shared_file_payload"],
            "exact_disjoint_sector_accounting": counts, "unassigned_intervals": evidence,
            "primary_path_table_copies": ppaths, "joliet_path_table_copies": jpaths,
            "primary_and_joliet_file_records": [len(pf), len(jf)],
            "primary_and_joliet_directory_records": [len(pd), len(jd)],
            "distinct_shared_file_extents": len(primary_extents),
            "shared_nonempty_records_counted_once": True, "cdfs_or_live_w32a_observed": False,
            "physical_disc_capacity_established": False, "author_image_layout_approved": False,
            "writes_media": False, "creates_iso": False, "release": "NO_GO"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original", type=Path, required=True)
    a = p.parse_args()
    try:
        print(json.dumps(scan(a.original), ensure_ascii=False, sort_keys=True, indent=2))
    except (OSError, ValueError) as exc:
        print(f"Read-only media audit rejected: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
