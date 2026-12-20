"""Read-only physical lineage and independent consumer checks for OMEGA 015."""
from hashlib import file_digest, sha256
import os
import stat
from pathlib import Path

SECTOR = 2048
MEDIA_BYTES = 281085952
ISO_SHA = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
MP0 = (68685, 87005344, "5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a")
FEA_SIZE = (20914, 37683255)
ALLOW = {"MP0": "BNLZ.MP0", "FEA": "BNLZ.FEA"}


def require(ok, what):
    if not ok:
        raise ValueError(what)


def dual(raw):
    require(len(raw) in (4, 8), "invalid dual-endian descriptor width")
    n = len(raw) // 2
    le = int.from_bytes(raw[:n], "little")
    require(le == int.from_bytes(raw[n:], "big"), "disagreeing dual-endian extent")
    return le


def get(stream, start, length, total):
    require(type(start) is type(length) is int and 0 <= start <= total
            and 0 <= length <= total - start, "directory extends outside original")
    stream.seek(start)
    b = stream.read(length)
    require(len(b) == length, "short original extent")
    return b


def extent(b):
    require(len(b) >= 34 and b[1] == 0 and b[26:28] == b"\0\0" and b[25] & 128 == 0,
            "original uses an unsupported extent")
    return dual(b[2:10]), dual(b[10:18]), bool(b[25] & 2)


def find(stream, parent, canonical, directory, encoding, total):
    lba, size, isdir = parent
    require(isdir and 34 <= size <= 32768, "invalid containing original directory")
    b = get(stream, lba * SECTOR, size, total)
    hits = []
    i = 0
    while i < len(b):
        n = b[i]
        if not n:
            k = min(len(b), (i // SECTOR + 1) * SECTOR)
            require(not any(b[i:k]), "nonzero directory padding")
            i = k
            continue
        require(34 <= n <= min(len(b) - i, SECTOR - (i % SECTOR)), "misbounded original directory record")
        row = b[i:i + n]
        end = 33 + row[32]
        require(33 < end <= len(row), "misbounded original identifier")
        raw_ident = row[33:end]
        if raw_ident not in (b"\0", b"\1"):
            name = raw_ident.decode(encoding)
            if name in (canonical, canonical + ";1"):
                hits.append(extent(row))
        i += n
    require(len(hits) == 1 and hits[0][2] is directory, "original identity missing or ambiguous: " + canonical)
    return hits[0]


def inventory(stream, total=MEDIA_BYTES):
    """Independent ISO9660 primary and Joliet resolution; no guest/native reader."""
    descriptors = {}
    ended = False
    for i in range(16, 32):
        row = get(stream, i * SECTOR, SECTOR, total)
        require(row[1:7] == b"CD001\x01", "not a bounded volume descriptor")
        if row[0] == 255:
            ended = True
            break
        if row[0] == 1 or (row[0] == 2 and row[88:91] in (b"%/@", b"%/C", b"%/E")):
            key = "Primary" if row[0] == 1 else "Joliet"
            require(key not in descriptors and dual(row[128:132]) == SECTOR, "ambiguous volume descriptor")
            descriptors[key] = extent(row[156:190])
    require(ended and set(descriptors) == {"Primary", "Joliet"}, "expected one primary and one Joliet tree")
    by_ns = {}
    for ns, root in sorted(descriptors.items()):
        enc = "ascii" if ns == "Primary" else "utf-16-be"
        parent = find(stream, root, "DB", True, enc, total)
        by_ns[ns] = {r: find(stream, parent, name, False, enc, total)[:2] for r, name in ALLOW.items()}
    require(by_ns["Primary"] == by_ns["Joliet"], "original namespaces do not identify the same physical bytes")
    return by_ns["Primary"]


def member_sha(stream, lba, size, total=MEDIA_BYTES):
    require(0 < size <= 128 * 1024**2 and 0 <= lba * SECTOR <= total - size,
            "invalid source member size")
    h = sha256()
    for offset in range(0, size, 1 << 20):
        h.update(get(stream, lba * SECTOR + offset, min(1 << 20, size - offset), total))
    return h.hexdigest()


def bind(iso, navigation, atlas, resources=None):
    path = Path(iso)
    nr = navigation["original"]
    require(nr["iso_sha256"] == atlas["original_iso_sha256"] == ISO_SHA
            and nr["mp0_sha256"] == MP0[2], "mixed original disc or navigation MP0")
    if resources is not None:
        require(resources == ISO_SHA, "mixed original disc for header corroboration")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as stream:
        first = os.fstat(fd)
        require(stat.S_ISREG(first.st_mode) and first.st_size == MEDIA_BYTES
                and file_digest(stream,"sha256").hexdigest() == ISO_SHA, "not exact original BeNeLux bytes")
        loc = inventory(stream)
        require(loc["MP0"] == MP0[:2] and loc["FEA"] == FEA_SIZE, "unexpected original physical resource extents")
        data = {r: {"lba": lba, "bytes": n, "sha256": member_sha(stream, lba, n)}
                for r, (lba, n) in sorted(loc.items())}
        last = os.fstat(fd)
        require((first.st_size,first.st_mtime_ns,first.st_ctime_ns) ==
                (last.st_size,last.st_mtime_ns,last.st_ctime_ns), "concurrent original source drift")
    require(data["MP0"]["sha256"] == MP0[2] == nr["mp0_sha256"]
            and data["FEA"]["sha256"] == atlas["source_fea_sha256"],
            "wrong full original member digest at consumer boundary")
    return {"namespace_extents_equal": True, "namespaces": ["Joliet", "Primary"], "original_iso_sha256": ISO_SHA,
            "files": data, "same_read_only_disc": True, "same_live_session": False,
            "composed_atlas_and_route": False,
            "resource_original_used_only_as_header_witness": resources is not None}
