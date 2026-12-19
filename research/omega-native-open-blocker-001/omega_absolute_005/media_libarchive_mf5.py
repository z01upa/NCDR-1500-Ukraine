"""Compare all exact eight media members with a separate libarchive reader.

Only the path->LBA join comes from the direct PVD topology reader. Names,
sizes, and all payload bytes come from libarchive; none are written to disk.
This is a read-only host check, not a physical drive, mount, or Siemens test.
"""
from __future__ import annotations

from argparse import ArgumentParser
import ctypes as C
from ctypes.util import find_library
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import stat

from media_layout_mf5 import BASE, BLOCK, PINS, Reader, canonical_hash, descriptors, need, parse_inputs, walk_namespace

TOPOLOGY = "1a7168d32edab751cafd081ba319f03e039287d0def503259587ce4ab6f67135"
ACCEPTED_FILE_COMPONENT = re.compile(r"[A-Z0-9_.\-\$~]+")


def normalized_path(raw):
    need(raw is not None, "archive entry has no filename")
    path = raw.decode("ascii").upper()
    if path.startswith("./"):
        path = path[2:]
    parts = path.split("/")
    if parts[-1].endswith(";1"):
        parts[-1] = parts[-1][:-2]
    if parts[-1].endswith("."):
        parts[-1] = parts[-1][:-1]
    need(all(ACCEPTED_FILE_COMPONENT.fullmatch(p) and p not in (".", "..") for p in parts),
         "unreviewed library pathname")
    return "/".join(parts)


def archive_reader():
    lib = C.CDLL(find_library("archive") or "libarchive.so.13")
    P, I, Z, S = C.c_void_p, C.c_int, C.c_size_t, C.c_char_p

    def define(name, ret, *args):
        f = getattr(lib, name)
        f.argtypes, f.restype = args, ret
        return f

    return {
        "new": define("archive_read_new", P),
        "support": define("archive_read_support_format_iso9660", I, P),
        "open": define("archive_read_open_filename", I, P, S, Z),
        "next": define("archive_read_next_header", I, P, C.POINTER(P)),
        "type": define("archive_entry_filetype", C.c_uint, P),
        "path": define("archive_entry_pathname", S, P),
        "size": define("archive_entry_size", C.c_int64, P),
        "read": define("archive_read_data", C.c_ssize_t, P, P, Z),
        "free": define("archive_read_free", I, P),
        "version": define("archive_version_string", S),
    }


def archive_all(lib, path, max_bytes):
    a = lib["new"]()
    need(a, "libarchive allocation failed")
    p = str(path).encode()
    out = {}
    try:
        need(lib["support"](a) == lib["open"](a, p, 65536) == 0, "libarchive ISO open did not complete")
        entry = C.c_void_p()
        buffer = C.create_string_buffer(512*1024)
        used = 0
        while (rc := lib["next"](a, C.byref(entry))) == 0:
            mode = lib["type"](entry)
            if mode == stat.S_IFDIR:
                continue
            need(mode == stat.S_IFREG, "unexpected type in ISO library reader")
            s = lib["size"](entry)
            key = normalized_path(lib["path"](entry))
            need(0 <= s <= max_bytes - used and key not in out,
                 "invalid distinct member or byte count")
            used += s
            remain, head, h = s, b"", sha256()
            while remain:
                sent = min(remain, len(buffer))
                got = lib["read"](a, buffer, sent)
                need(0 < got <= sent, "unexpected library payload read extent")
                chunk = buffer.raw[:got]
                if len(head) < 4:
                    head += chunk[:4-len(head)]
                h.update(chunk)
                remain -= got
            need(lib["read"](a, buffer, 1) == 0, "extra bytes after library member length")
            out[key] = {"bytes": s, "sha256": h.hexdigest(),
                        "envelope": "ZIP1" if head == b"zip\x01" else "DIRECT"}
        need(rc == 1, "libarchive returned a descriptor error before natural EOF")
    finally:
        lib["free"](a)
    return out


def one(lib, edition, path, old):
    size = path.stat().st_size
    need(path.is_file() and not path.is_symlink() and size == old["image_bytes"],
         "unreviewed source image")
    with path.open("rb") as f:
        need(file_digest(f, "sha256").hexdigest() == PINS[edition] == old["image_sha256"],
             "wrong original file digest")
        r = Reader(f, size)
        rows = [(lba, q) for lba, typ, q in descriptors(r) if typ == 1]
        need(len(rows) == 1, "not one pinned primary descriptor")
        lba, raw = rows[0]
        _, extents, _ = walk_namespace(r, raw, lba, "PVD")

    payload = archive_all(lib, path, size)
    by_key = {"/".join(parts): extent for parts, extent in extents.items()}
    need(set(payload) == set(by_key) and len(payload) == old["directory_counts"]["all_files"],
         "libarchive/raw PVD canonical roster differs")
    for pathname, data in payload.items():
        e = by_key[pathname]
        need(data["bytes"] == e.size, "libarchive/PVD payload size mismatch")
        data["lba"] = e.lba
    verified = canonical_hash(payload)
    need(verified == old["all_member_path_extent_sha256"],
         "alternate reader content enumeration mismatch")
    return {"members": len(payload), "payload_bytes": sum(p["bytes"] for p in payload.values()),
            "contents_bound_to_primary_lba_aggregate_sha256": verified,
            "complete_membership_lengths_and_sha_consensus": True}


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("topology", type=Path)
    ap.add_argument("original", metavar="CDID=ISO", nargs="+")
    a = ap.parse_args()
    raw = a.topology.read_bytes()
    need(sha256(raw).hexdigest() == TOPOLOGY, "wrong exact raw topology receipt")
    previous = json.loads(raw)
    inputs = parse_inputs(a.original)
    need(set(inputs) == set(PINS), "requires the full exact eight-edition set")
    lib = archive_reader()
    result = {e: one(lib, e, p, previous["originals"][e]) for e, p in inputs.items()}
    print(json.dumps({
        "schema": "omega-map-factory-005-libarchive-all-members-crosscheck-v1",
        "base_commit": BASE, "direct_topology_receipt_sha256": TOPOLOGY,
        "library": lib["version"]().decode(), "originals": result,
        "total_members": sum(r["members"] for r in result.values()),
        "independent_names_sizes_and_payload_reads": True,
        "raw_physical_lba_mapping_from_pvd_reader_not_libarchive": True,
        "provider_or_physical_drive_executed": False, "iso_written": False, "release": "NO_GO",
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
