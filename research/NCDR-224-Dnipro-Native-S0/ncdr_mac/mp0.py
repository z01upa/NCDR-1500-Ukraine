"""Read-only observed Siemens 2.0.0 MP0. All block IDs zero-based.
Layout evidence: original EUZ/IZ/SCZ and geometry_breakthrough/writer_v1/verify_mp0.py.
Nothing here implies OEM routing or geographically decoded bounds.
"""
import hashlib, os, stat, struct, zlib
from pathlib import Path
from functools import lru_cache

KNOWN = frozenset((
    "73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e",
    "6532140353fb3ec5a0776df9c0115bb00fe46be2c9c8e46041789884320cbf22",
    "d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a"))
MARKER = b"(*$SIEMENS&^)"
ENTRY = struct.Struct("<4iIHH")

def _sha(data):
    return hashlib.sha256(data).hexdigest()

def _key(path):
    p = Path(path).expanduser().resolve(strict=True)
    s = p.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_size > 2**32 - 1:
        raise ValueError("MP0: expected regular file under 4 GiB")
    return str(p), s.st_dev, s.st_ino, s.st_mtime_ns, s.st_ctime_ns, s.st_size

def _stable(key):
    if _key(key[0]) != key:
        raise ValueError("MP0 file changed during read")

@lru_cache(maxsize=3)
def _index(key):
    path, size = key[0], key[-1]
    with open(path, "rb") as f:
        h = f.read(114)
        if len(h) < 114 or not h.startswith(MARKER):
            raise ValueError("UNKNOWN_FORMAT: truncated or missing Siemens marker")
        count = struct.unpack_from("<I", h, 86)[0]
        if not count or count != struct.unpack_from("<H", h, 112)[0]:
            raise ValueError("MP0: invalid block count")
        first = 114 + 28 * count
        if first > size:
            raise ValueError("MP0: truncated index")
        table, opaque = f.read(24*count), f.read(4*count)
        if len(opaque) != 4*count:
            raise ValueError("MP0: short read")
        rows = tuple(ENTRY.iter_unpack(table))
        issues = {}
        cursor = first
        for i in sorted(range(count), key=lambda n:rows[n][4]):
            off, raw, packed = rows[i][4:]
            if off < first or not packed or not raw or off+packed > size:
                issues[i] = "invalid extent or zero length"
            elif off != cursor:
                issues[i] = "physical gap or overlap"
            cursor = max(cursor, off+packed)
        if cursor != size:
            issues[max(range(count), key=lambda n:rows[n][4])] = "payload extent does not match EOF"
        head = dict(zip(("marker","copyright","version","dataset_code","version_2"),
                        [h[j:j+16].split(b"\0",1)[0].decode("ascii","replace") for j in range(0,80,16)]))
        head["hex"] = h.hex()
        data = dict(size=size, block_count=count, header=head, header_sha256=_sha(h),
                    index_sha256=_sha(table), opaque_sha256=_sha(opaque), payload_start=first,
                    table_start=114, entry_size=24, index_errors=issues)
    _stable(key)
    return data, rows, issues

@lru_cache(maxsize=4)
def _hash(key):
    digest = hashlib.sha256()
    with open(key[0],"rb") as f:
        for buf in iter(lambda:f.read(1024*1024), b""):
            digest.update(buf)
    _stable(key)
    return digest.hexdigest()

def inspect(path):
    key = _key(path)
    try:
        d = _index(key)[0]
    except ValueError as e:
        return dict(mode="UNKNOWN_FORMAT", size=key[-1], sha256=_hash(key),
                    block_count=0, header={}, error=str(e))
    sha = _hash(key)
    return dict(d, header=d["header"].copy(), index_errors=d["index_errors"].copy(),
                sha256=sha, mode="STRICT_KNOWN_PROFILE" if sha in KNOWN else "DISCOVERY_READ_ONLY")

def _one(f, rows, issues, i):
    if type(i) is not int or not 0 <= i < len(rows):
        raise ValueError("MP0: block ID outside index")
    row = rows[i]
    off, length, packed = row[4:]
    meta = dict(id=i,entry_at=114+i*24,bbox_raw=list(row[:4]),offset=off,
                raw_size=length,compressed_size=packed,error=issues.get(i),
                compressed_sha256=None,raw_sha256=None)
    if i in issues:
        return meta, None
    f.seek(off)
    source = f.read(packed)
    meta["compressed_sha256"] = _sha(source)
    try:
        z = zlib.decompressobj()
        raw = z.decompress(source,length+1)
        if len(source)!=packed or len(raw)!=length or not z.eof or z.unconsumed_tail or z.unused_data:
            raise ValueError("bad zlib length, end or trailing bytes")
    except (ValueError,zlib.error) as e:
        meta["error"] = str(e)
        return meta, None
    meta["raw_sha256"] = _sha(raw)
    return meta, raw

def blocks(path):
    key = _key(path)
    _, rows, issues = _index(key)
    with open(key[0],"rb") as f:
        result = [_one(f,rows,issues,i)[0] for i in range(len(rows))]
    _stable(key)
    return result

def _selected(path,i):
    key = _key(path)
    _, rows, issues = _index(key)
    with open(key[0],"rb") as f:
        result = _one(f,rows,issues,i)
    _stable(key)
    return result

def raw_block(path,block_id):
    meta, raw = _selected(path,block_id)
    if raw is None:
        raise ValueError(meta["error"])
    return raw

def block(path,block_id):
    meta,raw = _selected(path,block_id)
    meta.update(preview_hex="",sections=[])
    if raw is not None:
        meta["preview_hex"] = raw[:64].hex(" ")
        if len(raw)>=46:
            directory = list(struct.iter_unpack("<HH",raw[:44]))
            offsets = [a for a,b in directory]
            if offsets == sorted(offsets) and offsets[0]==46 and offsets[-1]<=len(raw):
                meta["sections"] = [dict(id=i,offset=a,count=b) for i,(a,b) in enumerate(directory)]
                meta["unknown_44_45_hex"] = raw[44:46].hex()
    return meta
