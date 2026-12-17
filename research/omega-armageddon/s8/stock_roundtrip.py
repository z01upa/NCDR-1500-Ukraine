"""Privately restore BNLZ parcel 128; report only aggregate measurements."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from ncdr_mac.native_container import parts, inflate
from ncdr_mac.zip1 import read_index, iter_decoded_blocks
from writer import transplant_same_edge_domain

MANIFEST = "4f89232db8240787ac4434624b62861d8e7dc9c60e16434b625aec8fa6526724"


def verify(manifest_path, db):
    manifest = manifest_path.read_bytes()
    if sha256(manifest).hexdigest() != MANIFEST:
        raise ValueError("unpinned manifest")
    items, = [d["inventory"] for d in json.loads(manifest)["discs"]
              if d["reference_class"] == "REGIONAL_MAP"
              and any(r["path"] == "DB/BNLZ.MP0" for r in d["inventory"])]
    pins={r["path"]:r["sha256"] for r in items}

    def pinned(name):
        data = (db/name).read_bytes()
        if sha256(data).hexdigest() != pins["DB/"+name]:
            raise ValueError("unpinned " + name)
        return data

    mp = pinned("BNLZ.MP0")
    rd = pinned("BNL.RD")
    io = pinned("BNLZ.IOF")
    from io import BytesIO
    stream = BytesIO(io)
    index = read_index(stream,max_file_bytes=256<<20)
    size = sum(len(v) for _,v in iter_decoded_blocks(stream,index,page_profile="native_equal_size_stored"))
    nr, er = divmod(len(rd)-94,60)
    ni, ei = divmod(size-94,6)
    if er or ei or nr != ni:
        raise ValueError("RD/IOF domain")
    _, catalog, _, blocks = parts(mp)
    raw = inflate(blocks[128],catalog[128][5])
    entries = [list(struct.unpack_from("<HH",raw,4*i)) for i in range(11)]
    tail = raw[44:46]
    records = [raw[a:b] for (a,_),(b,_) in zip(entries,entries[1:])]
    count = entries[8][1]
    if not count or len(records[8]) != count*11:
        raise ValueError("control parcel has no valid S8")
    records[8]=b""
    entries[8][1]=0
    cursor = 46
    directory = bytearray()
    for i,(off,n) in enumerate(entries):
        directory.extend(struct.pack("<HH",cursor,n))
        if i < 10:cursor += len(records[i])
    blank = directory + tail + b"".join(records)+raw[entries[10][0]:]
    restored = transplant_same_edge_domain(raw,blank,nr,ni,source_revision=(rd,io),target_revision=(rd,io))
    if restored != raw:
        raise ValueError("rebuild differs")
    print(json.dumps({"stock_parcel":128,"s8_rows":count,"existing_s5":entries[5][1],"rebuilt_bytes":len(restored),"byte_exact":True,"native_test":False}))


if __name__ == "__main__":
    verify(*map(Path,sys.argv[1:]))
