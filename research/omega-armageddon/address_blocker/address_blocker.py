"""Pinned structural diagnosis only; no road or native claim."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from zipfile import ZipFile
import zlib

MP0 = "947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2"
NAMES = "6d0cc7f42bd27edb01759df20907c97965903de416766488e588caceb422ca72"

def parts(blob):
    if len(blob) < 114 or not blob.startswith(b"(*$SIEMENS&^)"):
        raise ValueError("MP0 header")
    count, = struct.unpack_from("<I",blob,86)
    if count != 98 or count != struct.unpack_from("<H",blob,112)[0]:
        raise ValueError("MP0 block count")
    cursor=114+28*count
    if cursor>len(blob):
        raise ValueError("MP0 catalog extent")
    catalog=list(struct.iter_unpack("<4iIHH",blob[114:114+24*count]))
    blocks=[]
    for *_box, offset, size, compressed in sorted(catalog,key=lambda row:row[4]):
        if offset!=cursor or not 44<=size or not compressed or offset+compressed>len(blob):
            raise ValueError("MP0 block extent")
        blocks.append(blob[offset:offset+compressed])
        cursor+=compressed
    if cursor!=len(blob):
        raise ValueError("MP0 trailing bytes")
    return None, sorted(catalog,key=lambda row:row[4]), None, blocks

def inflate(block,size):
    stream=zlib.decompressobj()
    raw=stream.decompress(block,size+1)
    if len(raw)!=size or not stream.eof or stream.unused_data or stream.unconsumed_tail:
        raise ValueError("MP0 stream boundary")
    return raw

def audit(blob, names):
    if sha256(blob).hexdigest() != MP0 or sha256(names).hexdigest() != NAMES:
        raise ValueError("outside the pinned evidence pair; repeat address audit")
    receipt = json.loads(names)
    street, = [r for r in receipt["cases"] if r["name"] == "KOSMICHNA"]
    _, catalog, _, blocks = parts(blob)
    s8 = s5 = 0
    for meta, block in zip(catalog, blocks, strict=True):
        raw = inflate(block, meta[5])
        s5 += struct.unpack_from("<H", raw, 22)[0]
        s8 += struct.unpack_from("<H", raw, 34)[0]
    if (len(catalog), s5, s8) != (98, 111138, 0):
        raise ValueError("pinned address inventory contradicted")
    return {"street":street["name"],"rd_ordinal":street["road_id"],
            "mp0_sha256":MP0,"blocks":len(catalog),"s5":s5,"s8":s8,
            "stock_registration_proven":False,"status":"NO_GO",
            "first_missing_address_link":"RD + house number to physical S5 via S8"}

if __name__ == "__main__":
    container=Path(sys.argv[1])
    if container.suffix.lower()==".zip":
        with ZipFile(container) as z:
            entry=z.getinfo("Map.NON_DRIVABLE.mp0lab")
            if entry.file_size!=1381047:
                raise ValueError("unexpected MP0 size")
            blob=z.read(entry)
    else:
        blob=container.read_bytes()
    print(json.dumps(audit(blob, Path(sys.argv[2]).read_bytes())))
