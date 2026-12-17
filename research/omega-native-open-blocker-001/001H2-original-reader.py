#!/usr/bin/env python3
"""Read-only 001-H2 regional ISO catalogue and original container reader.
No native execution, installation, media writing or OEM payload export.
"""
import argparse
import hashlib
import json
import struct
import zlib
from pathlib import Path

REGIONS = {"CD_7178", "CD_7182", "CD_7183", "CD_7184", "CD_7185",
           "CD_7186", "CD_7187", "CD_7188"}
COMPRESSED = {"AFF", "ASC", "CL", "CNY", "CT", "CTY", "IL", "IOF",
              "PDX", "PTI", "PTP", "RL", "RT", "TYP"}

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def read_at(f, pos, length):
    f.seek(pos)
    data = f.read(length)
    require(len(data) == length, "short read")
    return data

def both32(data, pos):
    le, be = struct.unpack_from("<I", data, pos)[0], struct.unpack_from(">I", data, pos+4)[0]
    require(le == be, "ISO endian fields disagree")
    return le

def records(f, offset, size):
    require(0 < size <= 16 * 1024 * 1024, "directory size")
    data = read_at(f, offset, size)
    pos = 0
    result = []
    while pos < size:
        n = data[pos]
        if n == 0:
            pos = (pos // 2048 + 1) * 2048
            continue
        record = data[pos:pos+n]
        require(n >= 34 and len(record) == n, "directory record")
        require(33 + record[32] <= n, "identifier length")
        name = record[33:33+record[32]].decode("ascii").split(";")[0]
        result.append((name, both32(record, 2) * 2048, both32(record, 10), record[25]))
        pos += n
    return result

def catalogue(f):
    pvd = read_at(f, 16*2048, 2048)
    require(pvd[:7] == b"\x01CD001\x01", "PVD")
    volume = pvd[40:72].decode("ascii").strip().upper()
    require(volume in REGIONS, "not a selected regional reference")
    require(pvd[128:132] == b"\x00\x08\x08\x00", "logical sector size")
    size = both32(pvd, 80) * 2048
    root = records(f, both32(pvd, 158)*2048, both32(pvd, 166))
    dirs = [r for r in root if r[0] == "DB" and r[3]&2]
    require(len(dirs) == 1, "DB directory")
    entries = [r for r in records(f, dirs[0][1], dirs[0][2])
               if r[0] not in ("\x00", "\x01") and not r[3]&2]
    require(len({r[0] for r in entries}) == len(entries), "duplicate DB filename")
    return volume, size, entries

def read_container(f, start, size):
    head = read_at(f, start, 16)
    require(head[:4] == b"zip\x01", "container magic")
    block, raw, largest = struct.unpack_from("<III", head, 4)
    require(block == 3072 and raw > 0 and largest > 0, "observed profile")
    n = (raw+block-1)//block
    require(16+4*(n+1) <= size, "offset table exceeds file")
    offsets = struct.unpack("<"+"I"*(n+1), read_at(f, start+16, 4*(n+1)))
    require(offsets[0] == 16+4*(n+1) and offsets[-1] == size, "offset endpoints")
    sha = hashlib.sha256()
    max_seen = 0
    for i, (a,b) in enumerate(zip(offsets, offsets[1:])):
        require(a < b and b-a <= largest, "packed block bounds")
        packed = f.read(b-a)
        require(len(packed) == b-a, "short packed block")
        dec = zlib.decompressobj()
        plain = dec.decompress(packed, block+1)
        require(dec.eof and not dec.unused_data and not dec.unconsumed_tail,
                "not one complete zlib stream")
        require(len(plain) == min(block, raw-i*block), "logical block length")
        sha.update(plain)
        max_seen = max(max_seen, b-a)
    return dict(blocks=n, raw_bytes=raw, packed_bytes=size, max_header=largest,
                max_observed=max_seen, logical_sha256=sha.hexdigest())

def charset_section(payload):
    # Laboratory data section only. Does not construct an OEM header or regional ABC.
    return struct.pack("<II", len(payload), len(payload)) + payload

def single_block(body):
    require(0 < len(body) <= 3072, "single-block profile")
    packed = zlib.compress(body, 9)
    return b"zip\x01"+struct.pack("<5I",3072,len(body),len(packed),24,24+len(packed))+packed

def inspect(path, full_hash=False):
    actual = path.stat().st_size
    with path.open("rb") as f:
        volume, expected, entries = catalogue(f)
        out = dict(volume=volume, expected_bytes=expected, actual_bytes=actual,
                   complete_size=(expected==actual), native_accepted=False,
                   db_count=len(entries), unavailable=[], resources=[])
        if full_hash and actual == expected:
            f.seek(0)
            out["iso_sha256"] = hashlib.file_digest(f, "sha256").hexdigest()
        for name, start, size, flags in entries:
            if start+size > actual:
                out["unavailable"].append(name)
                continue
            ext = name.rsplit(".",1)[-1]
            if ext == "ABC":
                b = read_at(f,start,size)
                require(len(b)>=94,"short ABC")
                payload=b[94:]
                out["abc"] = dict(bytes=size, counts=list(struct.unpack_from("<II",b,86)),
                    tail_sha256=hashlib.sha256(payload).hexdigest(),
                    prefinal_sha256=hashlib.sha256(payload[:-1]).hexdigest(),
                    terminal=payload[-1], section_roundtrip=charset_section(payload)==b[86:],
                    sha256=hashlib.sha256(b).hexdigest())
            elif ext in COMPRESSED:
                result=read_container(f,start,size)
                result.update(type=ext)
                if ext=="AFF":
                    require(result["blocks"]==1,"AFF block count")
                    b=read_at(f,start,size)
                    body=zlib.decompress(b[24:])
                    result["roundtrip"]=single_block(body)==b
                out["resources"].append(result)
    return out

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso",nargs="+",type=Path)
    p.add_argument("--full-hash",action="store_true")
    args=p.parse_args()
    print(json.dumps([inspect(i,args.full_hash) for i in args.iso],indent=2))
