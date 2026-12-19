"""Read-only dual namespace inventory; never creates or mounts an ISO."""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

SECTOR = 2048
BASE = "2875b66de35029b05fa3d7714e6a9797087bbc90"
PIN = {
    "7178": "6018955b273fb83966e38937f7b5eb84c37072b5e16fb21f62c5335774800811",
    "7182": "7e12d7e15ea10bcd82391eb4367f0e6a9861cdc200557c8d80fa099fdae83a28",
    "7183": "f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6",
    "7184": "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd",
    "7185": "ac013b7717698b96147b6c339ef7d75ae61738be0d366a5bd9baf5f8f22ab119",
    "7186": "58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c",
    "7187": "9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7",
    "7188": "295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb",
}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def duplex(data, at, size=4):
    a, b = data[at:at+size], data[at+size:at+2*size]
    check(len(a)==len(b)==size and a==b[::-1], "dual endian pair")
    return int.from_bytes(a,"little")


def read(f, at, size):
    f.seek(at)
    b=f.read(size)
    check(len(b)==size, "short ISO read")
    return b


def record(r, volume, codec):
    n = r[32] if len(r)>32 else 0
    check(34<=len(r)==r[0] and 0<n<=len(r)-33, "directory record size")
    check(r[1]==0 and r[26:28]==b"\0\0" and not r[25]&0x80, "special ISO extent unsupported")
    lba,size=duplex(r,2),duplex(r,10)
    check(lba<volume and lba*SECTOR+size<=volume*SECTOR, "extent outside volume")
    check(duplex(r,28,2)==1, "volume sequence")
    label=r[33:33+n]
    name=None if label in (b"\0", b"\1") else label.decode(codec)
    if name is not None:
        check(all(c not in name for c in ("/","\\","\0")) and name not in (".",".."),"illegal path")
    return name,lba,size,bool(r[25]&2)


def scan(f, desc, volume, codec):
    root = record(desc[156:190], volume, codec)
    todo=[("",root,0)]
    folders={}; files={}
    seen=set(); names={""}
    while todo:
        name,(_,lba,size,isdir),depth=todo.pop()
        check(isdir and depth<12 and (lba,size) not in seen and 0<size<=2**20,"directory cycle or size")
        seen.add((lba,size)); folders[name]=(lba,size)
        b=read(f,lba*SECTOR,size)
        at=0
        while at<size:
            n=b[at]
            if not n:
                end=min(size,(at//SECTOR+1)*SECTOR)
                check(not any(b[at:end]),"nonzero directory padding")
                at=end;continue
            check(at+n<=min(size,(at//SECTOR+1)*SECTOR),"directory record crossing")
            a=record(b[at:at+n],volume,codec)
            at+=n
            if a[0] is None:
                continue
            p=name+"/"+a[0].split(";",1)[0]
            check(p not in names,"duplicate path")
            names.add(p)
            if a[3]: todo.append((p,a,depth+1))
            else: files[p]=a[1:3]
    return files,folders


def scan_image(path, expected):
    with path.open("rb") as f:
        check(hashlib.file_digest(f,"sha256").hexdigest()==expected,"file SHA-256 != pinned original")
        desc=[read(f,SECTOR*n,SECTOR) for n in (16,17,18)]
        for t,d in zip((1,2,255),desc):
            check(d[:7]==bytes([t])+b"CD001\1","unexpected descriptor sequence")
        p,j,_=desc
        vol=duplex(p,80)
        check(vol==duplex(j,80) and all(duplex(d,128,2)==SECTOR for d in (p,j)),"volume geometry")
        check(j[88:91]==b"%/E","expected level 3 Joliet")
        check(path.stat().st_size>=vol*SECTOR,"truncated volume")
        pf,pd=scan(f,p,vol,"ascii")
        jf,jd=scan(f,j,vol,"utf-16-be")
    pe,je=Counter(pf.values()),Counter(jf.values())
    dbp={k.casefold():v for k,v in pf.items() if k.startswith("/DB/")}
    dbj={k.casefold():v for k,v in jf.items() if k.upper().startswith("/DB/")}
    return {"image_sha256":expected,"image_bytes":path.stat().st_size,"volume_sectors":vol,
            "file_records":[len(pf),len(jf)],"directory_records":[len(pd),len(jd)],
            "matched_physical_file_records":sum((pe&je).values()),
            "primary_only_extents":sum((pe-je).values()),"joliet_only_extents":sum((je-pe).values()),
            "db_casefold_name_to_extent_match":dbp==dbj,"db_file_count":len(dbp),
            "primary_has_root_4m_dat":"/4M.DAT" in pf,
            "joliet_has_root_4m_dat":any(k.casefold()=="/4m.dat" for k in jf),
            "primary_payload_bytes":sum(s for _,s in pf.values()),
            "primary_allocated_payload_sectors":sum((s+SECTOR-1)//SECTOR for _,s in pe),
            "tail_bytes_outside_declared_volume":path.stat().st_size-vol*SECTOR}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("originals",type=Path); a=p.parse_args()
    out={k:scan_image(a.originals/f"CD_{k}.iso",h) for k,h in PIN.items()}
    print(json.dumps({"base":BASE,"editions":out,"read_only":True,
                      "scope":"host media layout, not CDFS attach, optical capacity mandate or native read",
                      "release":"NO_GO"},sort_keys=True,indent=2))
