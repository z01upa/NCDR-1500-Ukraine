"""Build the original offline ROM/media read plan. No mount, guest, extraction or writes."""

from __future__ import annotations
from argparse import ArgumentParser
import ctypes as c
from ctypes.util import find_library
from hashlib import file_digest, sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
from stat import S_ISREG
import subprocess

BASE = "ee85fdb6b2f02438f717166de725df54c5fe9ee6"
TREE = Path("research/omega-native-open-blocker-001")
ISO = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
SIZE = 281_085_952
SECTOR = 2_048
FILE_NAMES = {
    "MP0": "BNLZ.MP0", "RT": "BNLZ.RT", "FEA": "BNLZ.FEA", "PDX": "BNLZ.PDX",
    "RD": "BNL.RD", "CTY": "BNLZ.CTY", "RL": "BNLZ.RL", "IOF": "BNLZ.IOF",
    "IL": "BNLZ.IL", "CT": "BNLZ.CT", "CL": "BNLZ.CL", "ZONE.CFG": "ZONE.CFG",
    "TYP": "BNLZ.TYP",
}
MAP_PROBE = ("MP0", "FEA", "PDX", "CTY", "RD")
ROM = "b34d0458dcc30cc9a130520969ba66a8de5f06e3d605b61540ebf3263328c77e"
ROM_PATH = "\\Windows\\LK841_17.fnt"
ROM_LEN = 6663
ROM_PROBE = ((0, 64), (64, 6599), (6652, 64), (6663, 64))
ROM_REOPEN = ROM_PROBE[:2]
PINNED = {
    "omega_absolute_015/integration/source_handoff_015.py":
        "38d83562c716b6b0ab809cdaa96fdbe21aea43a71ca786bc8eceaa11b6bb6d52",
    "omega_absolute_006/rom_reference.py":
        "d855cec473699b7c559178c4880c287e7db5ef1a85e3f2ed9e7b6eee6a113602",
    "omega_absolute_006/ROM-REFERENCE.json":
        "c986cfd437d6254257a47baff290e4e8d1282e56c4a7f2c181d6dd965776b57f",
    "genesis_003/alternative.json":
        "da33f6d2b22f9ed6dd9269bcc35771b7343bec2be81d7c706c87df3f5ab2619f",
}
MEDIA_SCOPE = "exact original offline ISO9660; not CDFS or a live volume"
ROM_SCOPE = "exact original offline FILES/packet; not W32A or W32H"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return sha256(raw).hexdigest()


def dump(obj):
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def pin(path, rel):
    data = (path / TREE / rel).read_bytes()
    need(sha(data) == PINNED[rel], "predecessor source or receipt drift")
    return data


def predecessor(path, rel, label):
    raw = pin(path, rel)
    loc = path / TREE / rel
    spec = spec_from_file_location(label, loc)
    m = module_from_spec(spec)
    exec(compile(raw, str(loc), "exec"), vars(m))
    return m


def windows(length):
    """Control windows for a single contiguous file. EOF is measured separately."""
    if type(length) is not int or length < 11:
        raise ValueError("input does not support the fixed short-tail probe")
    return [(0, 64), *([(2032, 64)] if length >= 2096 else []), (length - 11, 64), (length, 64)]


def sample(get, length, plan):
    return [{"offset": offset, "request": count,
             "count": min(count, length - offset),
             "sha256": sha(get(offset, min(count, length - offset)))}
            for offset, count in plan]


def at(reader, stream, offset, length):
    return reader.get(stream, offset, length, SIZE)


def directory(reader, stream, extent, encoding):
    lba, size, is_dir = extent
    need(is_dir and 34 <= size <= 32768, "invalid DB directory extent")
    data = at(reader, stream, SECTOR * lba, size)
    entries = {}
    i = 0
    while i < size:
        length = data[i]
        if not length:
            end = min(size, (i // SECTOR + 1) * SECTOR)
            need(not any(data[i:end]), "misbounded directory padding")
            i = end
            continue
        need(34 <= length <= min(size - i, SECTOR - i % SECTOR), "misbounded directory entry")
        row = data[i:i + length]
        end = 33 + row[32]
        need(33 < end <= length, "misbounded directory name")
        raw = row[33:end]
        if raw not in (b"\x00", b"\x01"):
            name = raw.decode(encoding).removesuffix(";1")
            need(name not in entries and '/' not in name and '\\' not in name, "ambiguous DB name")
            entries[name] = reader.extent(row)
        i += length
    return entries


def tree_inventory(reader, stream):
    namespaces = {}
    ended = False
    for block in range(16, 32):
        row = at(reader, stream, block * SECTOR, SECTOR)
        need(row[1:7] == b"CD001\x01", "invalid volume descriptor")
        if row[0] == 255:
            ended = True
            break
        if row[0] == 1:
            ns, encoding = "Primary", "ascii"
        elif row[0] == 2 and row[88:91] in (b"%/@", b"%/C", b"%/E"):
            ns, encoding = "Joliet", "utf-16-be"
        else:
            continue
        need(ns not in namespaces and reader.dual(row[128:132]) == SECTOR, "ambiguous descriptor")
        need(reader.dual(row[80:88]) * SECTOR == SIZE, "unexpected volume length")
        volume = row[40:72].decode(encoding).rstrip(" ")
        need(volume == "CD_7184", "unexpected original volume name")
        root = reader.extent(row[156:190])
        db = reader.find(stream, root, "DB", True, encoding, SIZE)
        entries = directory(reader, stream, db, encoding)
        need(entries and all(not is_dir and size > 0 and lba * SECTOR <= SIZE - size
                             for lba, size, is_dir in entries.values()), "not contiguous DB files")
        namespaces[ns] = (db, entries)
    need(ended and set(namespaces) == {"Primary", "Joliet"}, "expected both original namespaces")
    primary = namespaces["Primary"][1]
    need(primary == namespaces["Joliet"][1], "same-name Primary/Joliet files do not share extents")
    need(set(FILE_NAMES.values()) <= set(primary), "missing required resource path")
    extents = sorted((lba, (size + SECTOR - 1) // SECTOR) for lba, size, _ in primary.values())
    need(all(a + n <= b for (a, n), (b, _) in zip(extents, extents[1:])), "overlapping DB file extents")
    return primary, {k: v[0][0] for k, v in sorted(namespaces.items())}


def bind_api():
    lib = find_library("archive")
    need(lib is not None, "independent libarchive reader unavailable")
    a = c.CDLL(lib)
    ptr, ip, size = c.c_void_p, c.c_int, c.c_size_t
    prototypes = {
        "archive_read_new": (ptr,), "archive_read_support_format_iso9660": (ip, ptr),
        "archive_read_support_filter_none": (ip, ptr),
        "archive_read_open_fd": (ip, ptr, ip, size),
        "archive_read_next_header": (ip, ptr, c.POINTER(ptr)),
        "archive_read_data": (c.c_ssize_t, ptr, ptr, size),
        "archive_read_data_skip": (ip, ptr), "archive_read_free": (ip, ptr),
        "archive_entry_pathname": (c.c_char_p, ptr), "archive_entry_size": (c.c_int64, ptr),
        "archive_entry_filetype": (c.c_uint, ptr),
    }
    for name, (result, *args) in prototypes.items():
        f = getattr(a, name)
        f.restype = result
        f.argtypes = args
    return a


def archive_inventory(descriptor, expected):
    """Independent public libarchive file-stream, restricted to original inventory."""
    api = bind_api()
    obj = api.archive_read_new()
    need(bool(obj), "libarchive allocation failed")
    results = {}
    remaining_paths = {"DB/" + k: size for k, (_, size, _) in expected.items()}
    block = c.create_string_buffer(1 << 20)
    fd = os.dup(descriptor)
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        need(api.archive_read_support_format_iso9660(obj) == 0
             and api.archive_read_support_filter_none(obj) == 0
             and api.archive_read_open_fd(obj, fd, len(block)) == 0,
             "independent ISO9660 reader open failed")
        entry = c.c_void_p()
        for _ in range(4096):
            result = api.archive_read_next_header(obj, c.byref(entry))
            if result == 1:  # ARCHIVE_EOF
                break
            need(result == 0 and bool(entry), "independent ISO9660 reader header failed")
            raw = api.archive_entry_pathname(entry)
            need(raw is not None, "independent ISO9660 reader name failed")
            # The established library reads a name and file stream rather than a
            # precomputed extent. No output path is opened or written here.
            name = raw.removeprefix(b"./")
            if not name.startswith(b"DB/"):
                need(api.archive_read_data_skip(obj) == 0, "independent ISO9660 reader skip failed")
                continue
            key = name.decode("ascii")
            need(key in remaining_paths and api.archive_entry_filetype(entry) == 0o100000,
                 "independent DB entry absent, repeated or not a regular file")
            expected_size = remaining_paths.pop(key)
            need(api.archive_entry_size(entry) == expected_size, "independent file size differs")
            h = sha256()
            actual = 0
            while True:
                n = api.archive_read_data(obj, block, len(block))
                need(0 <= n <= len(block) and actual + n <= expected_size,
                     "independent ISO9660 read failed or exceeded file length")
                if not n:
                    break
                h.update(memoryview(block).cast("B")[:n])
                actual += n
            need(actual == expected_size, "short independent ISO9660 file")
            results[key[3:]] = h.hexdigest()
        else:
            raise ValueError("independent reader exceeded entry bound")
        need(not remaining_paths and results.keys() == expected.keys(), "independent DB inventory incomplete")
    finally:
        api.archive_read_free(obj)  # the caller's descriptor is not owned by libarchive
        os.close(fd)
    return results


def same_stat(a, b):
    keys = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    return all(getattr(a, k) == getattr(b, k) for k in keys)


def read_media(reader, iso):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(iso, flags), "rb", buffering=0) as stream:
        fd = stream.fileno()
        first = os.fstat(fd)
        need(S_ISREG(first.st_mode) and first.st_size == SIZE, "not the exact original media size")
        need(file_digest(stream, "sha256").hexdigest() == ISO, "media SHA is not exact CD_7184")
        loc, dirs = tree_inventory(reader, stream)
        exact = {n: reader.member_sha(stream, lba, size) for n, (lba, size, _) in sorted(loc.items())}
        independent = archive_inventory(fd, loc)
        need(exact == independent, "independent full-file digests disagree")
        resources = {}
        for role, name in sorted(FILE_NAMES.items()):
            lba, length, _ = loc[name]
            src = lba * SECTOR

            def get(start, count):
                return at(reader, stream, src + start, count)

            # A trailing raw sector is accessible in the image but is not
            # logically part of the file; its contents are not published.
            padding = (-length) % SECTOR
            shadow = sha256()
            for off in range(0, length + (1 if padding else 0), 1 << 20):
                shadow.update(get(off, min(1 << 20, length + (1 if padding else 0) - off)))
            padded_equal = shadow.hexdigest() == exact[name]
            need(padded_equal is (not padding), "padding-control mismatch")
            resources[role] = {"path": "DB/" + name, "start_lba": lba, "bytes": length,
                               "sha256": exact[name], "logical_tail_padding_bytes": padding,
                               "one_raw_padding_byte_excluded": bool(padding),
                               "probe_windows": sample(get, length, windows(length))}
        need(same_stat(first, os.fstat(fd)), "exact media changed during read-only observation")
        need(resources["MP0"]["sha256"] == reader.MP0[2], "immutable original MP0 mismatch")
    return {"scope": MEDIA_SCOPE, "iso_sha256": ISO, "iso_bytes": SIZE, "volume_label": "CD_7184",
            "db_directory_lbas": dirs, "namespaces_agree": True,
            "full_digests_agree": True, "reader_a": "bounded Primary/Joliet extents",
            "reader_b": "libarchive ISO9660 named file streams",
            "physical_db_members": {k: {"start_lba": loc[k][0], "bytes": loc[k][1],
                                        "sha256": exact[k]} for k in sorted(loc)},
            "resources": resources}


def read_rom(ref, repo, decoded):
    packet_path = decoded / "packets/00415_8d1fbcd8.bin"
    blob = packet_path.read_bytes()
    _, _, receipt = ref.oracle(
        (decoded / "addressed_image.bin").read_bytes(), (decoded / "address_map.json").read_bytes(),
        blob, pin(repo, "genesis_003/alternative.json"))
    need(receipt == json.loads(pin(repo, "omega_absolute_006/ROM-REFERENCE.json")), "immutable ROM oracle drift")
    raw = blob[:ROM_LEN]
    need(sha(raw) == ROM and sha(blob) != ROM, "incorrect logical ROM length")
    return {"scope": ROM_SCOPE, "addressed_image_sha256": receipt["inputs_sha256"]["addressed_image"],
            "path": ROM_PATH, "bytes": ROM_LEN, "sha256": ROM,
            "transport_bytes": len(blob), "packet_padding_excluded": 1,
            "probe_windows": sample(lambda a, n: raw[a:a+n], ROM_LEN, ROM_PROBE)}


def reference(repo, decoded, iso):
    exact = subprocess.run(("git", "--no-replace-objects", "-C", str(repo), "rev-parse", "HEAD"),
                           check=True, capture_output=True, text=True).stdout.strip()
    need(exact == BASE, "exact immutable OMEGA 016 checkout required")
    reader = predecessor(repo, "omega_absolute_015/integration/source_handoff_015.py", "_source_015")
    rom = predecessor(repo, "omega_absolute_006/rom_reference.py", "_rom_006")
    return {"schema": "omega017.provider-actual-original-source-plan.v1", "base": BASE,
            "release": "BLOCKER 001 / NO_GO", "scope": "read-only reference, never a native observation",
            "rom": read_rom(rom, repo, decoded), "media": read_media(reader, iso),
            "recorded_oem_boot": False, "stock_w32a": False, "stock_w32h": False,
            "stock_cdfs": False, "stock_data_manager": False, "new_gates_promoted": []}


def main():
    p = ArgumentParser(description=__doc__)
    for key in ("repo-016", "decoded", "benelux"):
        p.add_argument("--" + key, type=Path, required=True)
    a = p.parse_args()
    try:
        print(dump(reference(a.repo_016, a.decoded, a.benelux)), end="")
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError) as e:
        p.exit(2, f"OMEGA 017 provider source held: {e}\n")


if __name__ == "__main__":
    main()
