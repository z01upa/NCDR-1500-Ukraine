"""Pinned stock counterexample to (RD, raw S8 word) uniquely choosing an edge."""
from collections import defaultdict
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"factory"))
from tools.NCDR224_INDEPENDENT_VERIFIER import read as physical_read
from contract import read


def distinguish(raw, rd_count, iof_count):
    decoded = physical_read(raw)
    groups = defaultdict(set)
    for row in read(raw,rd_count,iof_count):
        groups[row.rd,row.word].add(row.edge)
    controls=[]
    for (rd,word),edges in sorted(groups.items()):
        for a,b in combinations(sorted(edges),2):
            def geometry(i):
                edge=decoded["edges"][i]
                if any(foreign for foreign,_ in edge["ends"]):
                    return None
                return tuple(decoded["coordinates"][h] for _,h in edge["ends"])
            u,v=map(geometry,(a,b))
            if u and v and u[0]!=u[1] and v[0]!=v[1] and set(u)!=set(v):
                controls.append((rd,word,a,b))
    return controls


def compare(path, manifest):
    from ncdr_mac.native_container import parts, inflate
    from ncdr_mac.zip1 import read_index, iter_decoded_blocks
    blob=manifest.read_bytes()
    if sha256(blob).hexdigest() != "4f89232db8240787ac4434624b62861d8e7dc9c60e16434b625aec8fa6526724":
        raise ValueError("manifest")
    records, = [d["inventory"] for d in json.loads(blob)["discs"]
                if any(r["path"]=="DB/BNLZ.MP0" for r in d["inventory"])]
    pins={r["path"]:r["sha256"] for r in records}
    def pinned(name):
        data=(path/name).read_bytes()
        if sha256(data).hexdigest()!=pins["DB/"+name]:
            raise ValueError("wrong source revision")
        return data
    mp=pinned("BNLZ.MP0")
    rd=pinned("BNL.RD")
    io=pinned("BNLZ.IOF")
    from io import BytesIO
    stream=BytesIO(io)
    index=read_index(stream,max_file_bytes=256<<20)
    logical=sum(len(v) for _,v in iter_decoded_blocks(stream,index,page_profile="native_equal_size_stored"))
    nr,er=divmod(len(rd)-94,60)
    ni,ei=divmod(logical-94,6)
    if er or ei or nr!=ni:raise ValueError("domain")
    _,cat,_,blocks=parts(mp)
    for ordinal in (139,141):
        raw=inflate(blocks[ordinal],cat[ordinal][5])
        cases=distinguish(raw,nr,ni)
        if not cases:raise ValueError("no distinguishing pair")
        print(json.dumps({"parcel":ordinal,"pairs":len(cases),"house_selection_observed":False,"native_test":False}))


if __name__=="__main__":
    compare(*map(Path,sys.argv[1:]))
