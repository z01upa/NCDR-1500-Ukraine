"""Read-only structural control for eight explicitly pinned original regional ISOs."""
import argparse
from collections import Counter
from hashlib import file_digest
import json
from pathlib import Path
from struct import unpack_from
import zlib

from zone_modes import NAVREM_SUFFIX, plan_names

ISOS = {
    "7178": "6018955b273fb83966e38937f7b5eb84c37072b5e16fb21f62c5335774800811",
    "7182": "7e12d7e15ea10bcd82391eb4367f0e6a9861cdc200557c8d80fa099fdae83a28",
    "7183": "f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6",
    "7184": "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd",
    "7185": "ac013b7717698b96147b6c339ef7d75ae61738be0d366a5bd9baf5f8f22ab119",
    "7186": "58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c",
    "7187": "9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7",
    "7188": "295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb",
}
COLS = {"CT": (20,14,94), "CL": (19,44,94), "RL": (21,61,94),
        "RD": (4,60,94), "CTY": (3,178,94), "AFF": (2,44,94),
        "STT": (13,114,94), "CNY": (12,174,94), "TYP": (1,54,94),
        "IOF": (21,6,0), "PTI": (27,460,0), "PTP": (8,56,0)}
MG = {"MG1", "MG2", "MG3", "MP0"}
KINDS = set(COLS) | MG | {"RT", "PDX", "IL", "ASC", "ABC", "FEA", "CFG"}


def need(condition, why):
    if not condition:
        raise ValueError(why)


def read(f, offset, size):
    f.seek(offset)
    b = f.read(size)
    need(len(b) == size, "short extent")
    return b


def entry(r):
    sector, = unpack_from("<I",r,2)
    length, = unpack_from("<I",r,10)
    need(sector == unpack_from(">I",r,6)[0] and length == unpack_from(">I",r,14)[0],
         "ISO endian replicas disagree")
    return sector*2048, length


def directory(f, extent):
    o, size = extent
    need(0 < size <= 1024*1024, "directory size")
    b = read(f,o,size)
    found = {}
    p = 0
    while p < len(b):
        n = b[p]
        if not n:
            p = (p//2048+1)*2048
            continue
        r = b[p:p+n]
        need(len(r) >= 34 and r[32]+33 <= len(r), "bad ISO record")
        name = r[33:33+r[32]]
        if name not in (b"\0",b"\1"):
            name = name.decode("ascii").split(";",1)[0]
            need(name not in found, "duplicate ISO name")
            found[name] = entry(r)
        p += n
    return found


def resource(f, extent, full=False):
    o, size = extent
    h = read(f,o,min(114,size))
    if h[:4] != b"zip\1":
        return read(f,o,size) if full else h, size, False
    page, logical, _ = unpack_from("<III",h,4)
    need(114 <= page <= 65536 and 94 <= logical <= 512*1024*1024,"unexpected page or length")
    n = (logical+page-1)//page
    stop = n if full else 1
    need(not full or logical <= 32*1024*1024,"full-read bound")
    offsets = unpack_from(f"<{stop+1}I",read(f,o+16,4*(stop+1)))
    need(offsets[0] == 16+4*(n+1) and (not full or offsets[-1]==size),"index extent")
    rows = []
    for i, (a,b) in enumerate(zip(offsets,offsets[1:])):
        need(a < b <= size and b-a <= 2*page,"page extent")
        expected = min(page,logical-i*page)
        packed = read(f,o+a,b-a)
        if len(packed) == expected:
            raw = packed
        else:
            dz = zlib.decompressobj()
            raw = dz.decompress(packed,expected+1)
            need(dz.eof and not dz.unused_data and not dz.unconsumed_tail,"zlib framing")
        need(len(raw) == expected,"page length")
        rows.append(raw)
    return b"".join(rows), logical, True


def audit(id_no, path):
    with path.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest() == ISOS[id_no], "not the pinned original")
        pvd = read(f,16*2048,2048)
        need(pvd[:7] == b"\1CD001\1","not ISO9660 PVD")
        db = directory(f,directory(f,entry(pvd[156:]))["DB"])
        files = {name.rsplit(".",1)[-1]: extent for name,extent in db.items()}
        need(len(files)==len(db) and set(files)==KINDS,"not the expected inventory")
        tokens = read(f,*files["CFG"]).split()
        stem = tokens[0].decode("ascii")
        names = plan_names(stem,tokens[-1],slots=tuple(NAVREM_SUFFIX))
        need(set(names.values())==set(db)-{"ZONE.CFG"},"NavigationRem filename plan")
        data = {}
        for kind,extent in files.items():
            head,L,wrapped = resource(f,extent,kind in {"CTY","CNY","STT","ASC"})
            data[kind] = head,L,wrapped
        typed = {k:unpack_from("<HII",d[0],84) for k,d in data.items() if k not in {"FEA","CFG"}}
        for k,(role,stride,base) in COLS.items():
            r,n,actual = typed[k]
            need(r==role and actual==base+n*stride and data[k][1]==94+n*stride,k)
        for k in MG:
            r,n,actual = typed[k]
            need(r==7 and data[k][1]==114+28*n+actual,k)
        need(typed["RT"]==(22,0,data["RT"][1]) and typed["PDX"]==(26,0,0),"RT/PDX")
        need(typed["ABC"]==(28,data["ABC"][1]-94,data["ABC"][1]-94),"ABC")
        need(typed["IL"][0]==20 and typed["IL"][2]==data["IL"][1]-94,"IL")
        need(typed["IOF"][1]==typed["RD"][1] and typed["PTI"][1]==typed["PTP"][1],"resource counts")
        cty,cny,stt,asc = (data[k][0] for k in ("CTY","CNY","STT","ASC"))
        cities,nc,ns = (typed[k][1] for k in ("CTY","CNY","STT"))
        need(typed["ASC"][:2]==(18,cities) and len(asc)==198+cities+typed["ASC"][2],"ASC")
        country = [unpack_from("<HH",cny,94+174*i) for i in range(nc)]
        need(all(row==i and group<ns for i,(row,group) in enumerate(country)),"CNY ordinals")
        need(all(unpack_from("<H",stt,94+114*i)[0]==i for i in range(ns)),"STT ordinals")
        tag = None
        group = -1
        seen = set()
        direct = shifted_fail = 0
        for i in range(cities):
            raw_tag = asc[198+i]
            if raw_tag != tag:
                group += 1
                tag = raw_tag
            self_id,cny_id = unpack_from("<IH",cty,94+178*i)
            need(self_id==i and cny_id<nc and country[cny_id][1]==group,"CTY/CNY/ASC join")
            direct += cny_id==group
            shifted_fail += cny_id+1==nc or country[cny_id+1][1]!=group
            seen.add(cny_id)
        need(len(seen)==nc and group+1==ns,"orphan CNY/STT")
        families = Counter("ZONE text" if k=="CFG" else "SIEMENS" if d[0].startswith(b"SIEMENS") else
                           "other prefix" for k,d in data.items())
        return {"resources":len(files),"zone_names_matched":len(names),"families":families,"wrapped":sum(x[2] for x in data.values()),
                "cities":cities,"CNY":nc,"STT":ns,"direct_CTY_STT_matches":direct,
                "shifted_CNY_failures":shifted_fail}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("original",nargs="+",help="one or more ID=/path/to/original.iso")
    args=p.parse_args()
    pairs=dict(x.split("=",1) for x in args.original)
    if len(pairs)!=len(args.original) or not set(pairs)<=set(ISOS):
        p.error("provide distinct known disc IDs")
    print(json.dumps({k:audit(k,Path(v)) for k,v in sorted(pairs.items())},indent=2,sort_keys=True))


if __name__=="__main__":
    main()
