"""Read-only independent Joliet Level 3 tree and path-table concordance."""
import argparse
import hashlib
import json
import os
import stat
from pathlib import Path
from optical_paths import read_image
from primary_tree import dual, read_at

B = 2048

def check(ok, msg):
    if not ok:
        raise ValueError(msg)

def ident(raw):
    name = raw.decode("utf-16-be").removesuffix(";1").removesuffix(".")
    check(name and name not in (".", "..") and "/" not in name and "\\" not in name
          and name.isprintable(), "invalid Joliet pathname")
    return name

def record(raw, blocks):
    check(34 <= len(raw) == raw[0] and raw[1] == 0, "bad directory record")
    n = raw[32]
    end = 33 + n + (not n % 2)
    check(n > 0 and end <= len(raw) and not any(raw[33+n:]), "bad record tail")
    check(raw[25] in (0, 1, 2, 3) and not any(raw[26:28]) and dual(raw, 28, 2) == 1,
          "unsupported Joliet extent features")
    lba, size = dual(raw, 2, 4), dual(raw, 10, 4)
    check(lba < blocks and lba * B + size <= blocks * B, "extent outside volume")
    name = raw[33:33+n]
    isdir = bool(raw[25] & 2)
    if name in (b"\0", b"\1"):
        check(isdir, "dot is not directory")
        name = "." if name == b"\0" else ".."
    else:
        name = ident(name)
    return name, (lba, size, isdir)

def path_index(raw, order):
    off = 0
    rows = []
    while off < len(raw):
        check(off + 8 <= len(raw), "short path row")
        n, attrs = raw[off:off+2]
        end = off+8+n
        check(n > 0 and not attrs and end+(n%2) <= len(raw)
              and not any(raw[end:end+n%2]), "bad path row")
        lba = int.from_bytes(raw[off+2:off+6], order)
        parent = int.from_bytes(raw[off+6:off+8], order)
        name = raw[off+8:end]
        off = end+n%2
        if not rows:
            check(parent == 1 and name == b"\0", "bad path root")
            path = "/"
        else:
            check(0 < parent <= len(rows), "bad path parent")
            path = rows[parent-1][0].rstrip("/")+"/"+ident(name)
        rows.append((path, lba, parent))
    check(len({x[0] for x in rows}) == len(rows), "duplicate path")
    return rows

def inspect(f, size, lba):
    s = read_at(f, B*lba, B)
    check(s[:7] == b"\x02CD001\x01" and s[88:91] == b"%/E", "not Level 3")
    count = dual(s, 80, 4)
    check(count * B == size and dual(s, 128, 2) == B, "invalid volume extent")
    tsize = dual(s, 132, 4)
    check(0 < tsize <= 2**20, "unsupported path table length")
    tables = []
    for off, order in ((140,"little"),(144,"little"),(148,"big"),(152,"big")):
        pos = int.from_bytes(s[off:off+4], order)
        if not pos:
            check(off in (144, 152), "mandatory path table absent")
            continue
        check(pos*B+tsize <= size, "path table outside volume")
        tables.append(path_index(read_at(f,pos*B,tsize),order))
    check(tables and all(t == tables[0] for t in tables[1:]), "path table disagreement")
    name, root = record(s[156:156+s[156]],count)
    check(name == ".", "missing root")
    queue = [("/",root,root,0)]
    nodes, dirs, seen = {}, {}, set()
    while queue:
        p, val, par, depth = queue.pop()
        check(p not in nodes and p not in dirs and len(nodes)+len(dirs)<8000 and depth<=16,
              "duplicate path or unsupported tree size")
        sector, n, isdir = val
        if not isdir:
            nodes[p] = (sector,n)
            continue
        check(sector not in seen and 0 < n <= 512*1024 and not n % B, "directory cycle or size")
        seen.add(sector)
        dirs[p] = sector
        data = read_at(f,sector*B,n)
        entries, cur = {}, 0
        while cur < n:
            limit = (cur//B+1)*B
            length = data[cur]
            if not length:
                check(not any(data[cur:limit]), "invalid sector padding")
                cur = limit
                continue
            check(cur+length <= limit, "record crosses sector")
            nm, row = record(data[cur:cur+length],count)
            check(nm not in entries, "duplicate directory record")
            entries[nm] = row
            cur += length
        check(list(entries)[:2] == [".",".."] and entries.pop(".")==val and entries.pop("..")==par,
              "dot extent mismatch")
        queue.extend((p.rstrip("/")+"/"+k,v,val,depth+1) for k,v in entries.items())
    check(dirs == {p:l for p,l,_ in tables[0]}, "path index disagrees with directory tree")
    return s[40:72].decode("utf-16-be").rstrip(), dirs, nodes

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("iso",type=Path)
    args=a.parse_args()
    basic=read_image(args.iso)
    v=[x["lba"] for x in basic["descriptors"] if x["type"]==2]
    check(len(v)==1,"expect one supplementary descriptor")
    fd=os.open(args.iso,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(fd)
        check(stat.S_ISREG(before.st_mode),"regular image required")
        vol,dirs,nodes=inspect(f,before.st_size,v[0])
        f.seek(0)
        check(hashlib.file_digest(f,"sha256").hexdigest()==basic["image_sha256"],"image changed")
        after=os.fstat(fd)
        check(all(getattr(before,k)==getattr(after,k) for k in ("st_size","st_mtime_ns","st_ctime_ns")),
              "image changed during verification")
    pri={k:(r["lba"],r["size"]) for k,r in basic["nodes"].items() if r["kind"]=="file"}
    pdir={k for k,r in basic["nodes"].items() if r["kind"]=="directory"}
    check(vol==basic["volume_identifier"],"volume labels differ")
    print(json.dumps({"volume":vol,"level":3,"descriptor_lba":v[0],
        "files":len(nodes),"directories":len(dirs),"matching_paths_and_file_extents":sum(
          pri.get(p)==row for p,row in nodes.items()),"primary_file_count":len(pri),
        "same_path_sets":set(pri)==set(nodes),"same_directory_sets":pdir==set(dirs),
        "all_file_extents_equal":pri==nodes,"native_mount_tested":False},sort_keys=True,indent=2))
    check(pri==nodes and pdir==set(dirs),"primary and supplementary views differ")

if __name__=="__main__":
    main()
