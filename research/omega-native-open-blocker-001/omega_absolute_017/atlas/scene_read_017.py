"""Independent reader for the bounded, disabled OMEGA017 FEA scene.

This is neither a general FEA reader nor an OEM context emulator. The wire
directory and row reader import no producer, label codec or rasterizer.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import json
import os
import re
import stat
import struct
import zlib

BASE = "ee85fdb6b2f02438f717166de725df54c5fe9ee6"
TREE = "research/omega-native-open-blocker-001"
NO_GO = "BLOCKER 001 / NO_GO"
KEYS = ((50, 100, 200, 500), (1000, 2000, 5000), (10000, 20000),
        (50000, 100000, 200000, 500000))
LIMIT = 1_000_000
ROW = struct.Struct(">BBHiiiB")
ORD = struct.Struct(">IIH")
FEA_NAME = "SCENE.NON_DRIVABLE.fealab"
LINEAGE_NAME = "SCENE-LINEAGE.json"
PROOF_NAME = "RECEIPT.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(b):
    return sha256(b).hexdigest()


def encoded(v):
    return (json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def strict(b):
    def pairs(rows):
        d = dict(rows)
        require(len(d) == len(rows), "duplicate JSON key")
        return d
    return json.loads(b, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON number")))


def record(b):
    return {"bytes": len(b), "sha256": sha(b)}


def plain(path, cap=LIMIT):
    """Bound reads and reject link substitutions; never dereference a file link."""
    require(isinstance(path, Path) and type(cap) is int and cap > 0, "invalid reviewed artifact path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        a = os.fstat(f.fileno())
        require(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and 0 < a.st_size <= cap,
                "reviewed ordinary artifact expected")
        b = f.read(cap+1)
        z = os.fstat(f.fileno())
        present = path.lstat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    require(len(b) == a.st_size and identity(a) == identity(z) == identity(present),
            "artifact changed while reading")
    return b


def hex256(x):
    return isinstance(x, str) and re.fullmatch(r"[0-9a-f]{64}", x) is not None


def xy(p):
    require(isinstance(p, (tuple, list)) and len(p) == 2 and all(type(n) is int for n in p)
            and abs(p[0]) <= 17_999_999 and abs(p[1]) <= 9_000_000, "invalid source x/y")
    return tuple(p)


@dataclass(frozen=True)
class Feature:
    level: int
    cell: int
    ordinal: int
    kind: int
    mask: int
    a: tuple[int, int]
    b: tuple[int, int]
    label: bytes = b""
    raw: bytes = b""

    def value(self):
        return [self.level,self.cell,self.ordinal,self.kind,self.mask,list(self.a),list(self.b),
                self.label.decode("ascii")]


def inflate(b, n):
    require(0 < len(b) <= n <= LIMIT, "cell span outside reviewed envelope")
    if len(b) == n:
        return b
    d = zlib.decompressobj()
    p = d.decompress(b, n+1)
    require(len(p) == n and d.eof and not d.unconsumed_tail and not d.unused_data,
            "cell does not exactly consume compressed span")
    return p


def read_fea(blob):
    require(isinstance(blob, bytes) and 404 <= len(blob) <= LIMIT and blob[:88] == bytes(88),
            "missing explicit disabled FEA header")
    nlevels, raw_limit, stored_limit = struct.unpack_from(">III", blob, 88)
    require(nlevels == 4, "wrong FEA level count")
    directory, result, grids = 404, [], []
    raw_max, stored_max = 0, 0
    for level, keys in enumerate(KEYS):
        d = 100 + level*76
        west,south,east,north,dx,dy,nx,ny,branch,nslots = struct.unpack_from(">10i", blob, d)
        xy((west,south)); xy((east,north))
        require(min(nx,ny) > 0 and nx*ny <= 2048 and min(dx,dy) > 1
                and east == west + dx*nx-1 and north == south + dy*ny-1
                and branch == (190 if level else 0) and nslots == len(keys),
                "wrong bounded level geometry")
        require(struct.unpack_from(f">{nslots}I",blob,d+40) == keys
                and blob[d+40+4*nslots:d+72] == bytes(32-4*nslots)
                and struct.unpack_from(">I",blob,d+72)[0] == directory, "level keys or directory")
        tail = directory + (nx*ny+1)*ORD.size
        require(tail <= len(blob), "out-of-file cell directory")
        cells = list(ORD.iter_unpack(blob[directory:tail]))
        require(cells[0][0] == tail and cells[-1][1:] == (0,0), "wrong directory head or sentinel")
        grids.append([west,south,dx,dy,nx,ny])
        for i, ((a, logical, count),(z, _, _)) in enumerate(zip(cells,cells[1:])):
            require(tail <= a <= z <= len(blob), "wrong cell span")
            if a == z:
                require(logical == count == 0, "empty/directory disagreement")
                continue
            require(level > 0 and count > 0 and count <= 4096, "unexpected fine-level or unindexed cells")
            raw = inflate(blob[a:z], logical)
            raw_max, stored_max = max(logical, raw_max), max(z-a, stored_max)
            x, y = west + i%nx*dx, south + i//nx*dy
            closed = lambda p: x <= p[0] <= min(east,x+dx) and y <= p[1] <= min(north,y+dy)
            pos = 0
            for j in range(count):
                start = pos
                require(pos+18 <= logical, "truncated row header")
                kind,flags,sub,n,ax,ay,mask = ROW.unpack_from(raw,pos)
                require(n == 2 and 0 < mask < 1<<nslots and sub == 1025, "unsupported feature flags")
                first = ax, ay
                text = b""
                if kind == 190:
                    require(flags == 2 and mask == ((7,3,7)[level-1])
                            and raw[pos+17] == 0 and pos+30 <= logical, "outside single stroke lane")
                    q = struct.unpack_from(">iihh",raw,pos+18)
                    require(q[:2] == first, "line absolute point differs")
                    second = first[0]+q[2],first[1]+q[3]
                    pos += 30
                elif kind == 195:
                    require(level == 3 and flags == 7 and mask == 4, "label outside authorship window")
                    cut = raw.find(b"\0",pos+17,min(pos+52,logical))
                    require(cut > pos+17 and cut+17 <= logical, "short/bad title terminator")
                    text = raw[pos+17:cut]
                    require(text.strip() and all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -'." for c in text),
                            "title bytes outside reviewed simple ASCII")
                    q = struct.unpack_from(">4i",raw,cut+1)
                    require(q[:2] == first, "label first absolute point differs")
                    second = q[2:]
                    require(x <= second[0] < x+dx and y <= second[1] < y+dy, "label has wrong owner")
                    pos = cut+17
                else:
                    raise ValueError("unreviewed row kind")
                require(first != second and closed(first) and closed(second), "collapsed or foreign feature")
                result.append(Feature(level,i,j,kind,mask,first,second,text,raw[start:pos]))
            require(pos == logical, "unconsumed FEA record bytes")
        directory = cells[-1][0]
    require(directory == len(blob) and (raw_max,stored_max) == (raw_limit,stored_limit), "file tail/maxima")
    require(grids.count(grids[0]) == 4 and all(any(f.kind==190 and f.level==l for f in result) for l in (1,2,3)),
            "bounded map profile must share a grid with real roads")
    return tuple(result), grids[0]


def revision_ids(road, pack):
    r, e = road["revision_sha256"], road["edition_sha256"]
    require(hex256(r) and hex256(e) and pack["edition_sha256"] == e,
            "address/road edition mismatch")
    return {"road_revision_sha256":r, "edition_sha256":e}


def open_compiled(out, *, road, pack):
    """Check exact disabled physical FEA against independently opened roles."""
    require(out.is_dir() and not out.is_symlink() and out.name.endswith(".NON_DRIVABLE"),
            "not a disabled scene directory")
    pre = strict(plain(out/PROOF_NAME))
    ids = revision_ids(road,pack)
    require(pre["schema"] == "omega017-held-fea-v1" and pre["release"] == NO_GO
            and pre["live_atlas"] is False and pre["installable"] is False
            and pre["gates_promoted"] == [] and all(pre[k] == v for k,v in ids.items()),
            "scene tied to different edition or scope")
    names = pre["files"]
    require(isinstance(names,dict) and {FEA_NAME,LINEAGE_NAME} <= set(names)
            and all(re.fullmatch(r"[A-Z0-9._-]+\.(?:fealab|png|json)", n, re.I) for n in names)
            and set(names)|{PROOF_NAME} == {p.name for p in out.iterdir()}, "scene role inventory")
    blobs = {k:plain(out/k) for k in names}
    require({k:record(v) for k,v in blobs.items()} == names, "scene file/receipt mismatch")
    fs, g = read_fea(blobs[FEA_NAME])
    lookup = strict(blobs[LINEAGE_NAME])
    require(all(lookup[k] == v for k,v in ids.items()) and lookup["grid"] == g
            and lookup["fea_sha256"] == sha(blobs[FEA_NAME]) and lookup["label_policy"] == pre["label_policy"], "lineage revision does not match actual bytes")
    verify_lineage(fs, lookup["features"], road["owners"], pack["street_names"], pre["label_policy"])
    return pre, lookup, fs


def edge_refs(owners):
    accum = {}
    physical = set()
    for row in owners:
        key = row["s5_key"]
        require(type(key) is int and key not in physical and isinstance(row["edge"], str),
                "duplicate physical S5 key")
        physical.add(key)
        require(isinstance(row["ends"], list) and len(row["ends"]) == 2
                and [e["side"] for e in row["ends"]] == [0,1], "endpoint orientation")
        t = tuple(tuple(e["typed_xyz"]) for e in row["ends"])
        for p in t:
            require(len(p) == 3 and type(p[2]) is int and -128 <= p[2] <= 127, "typed edge endpoint")
            xy(p[:2])
        name = row["street_id"]
        require(type(name) is str and name, "missing independently parsed S7 street ID")
        rd = row["rd"]
        require(type(rd) is int and rd >= 0, "missing independently parsed S7 RD")
        id_ = row["edge"]
        same = (t,rd,name)
        if id_ not in accum:
            accum[id_] = [same, []]
        require(accum[id_][0] == same, "reciprocal S5 changes typed geometry or S7")
        accum[id_][1].append(key)
    require(accum and len(accum) <= 512, "outside small independent visual lane")
    return {k:(info,tuple(sorted(keys))) for k,(info,keys) in sorted(accum.items())}


def exact_name(names, rd):
    token = names.get(rd)
    require(isinstance(token,(str,bytes)), "RD/TYP name missing in physical archive")
    if type(token) is str:
        token = token.encode("ascii")
    require(1 <= len(token) <= 34 and token.strip() == token and
            all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -'." for c in token),
            "physical RD/TYP name outside label policy")
    return token


def display_name(names,rd,policy):
    name=exact_name(names,rd)
    require(policy in ("full-name","reviewed-first-word"),"unknown author label policy")
    if policy=="full-name":
        return name
    short=name.split()[0]
    require(1<=len(short)<=6 and all(65<=c<=90 for c in short),"first word is not a reviewed short title")
    require(sum(exact_name(names,k).split()[0]==short for k in names)==1,"ambiguous short label in this edition")
    return short


def verify_lineage(features, refs, owners, names, policy="full-name"):
    """Independently relate decoded byte rows to typed source occurrences.

    Per-edge continuity and direction are verified even for identical XY
    (different source IDs). Each rounded boundary is within the L1 half-grid
    error of the exact source segment; no invented stroke or logical join.
    """
    edges = edge_refs(owners)
    require(type(refs) is list and len(features) == len(refs), "missing row provenance")
    lines, titles = {}, {}
    for f, row in zip(features,refs,strict=True):
        require(isinstance(row,dict) and row["wire"] == f.value(), "lineage does not name the physical row")
        (t,rd,street_id), keys = edges[row["edge"]]
        require(row["physical_s5_keys"] == list(keys) and row["rd"] == rd
                and row["street_id"] == street_id, "not the exact typed S5/S7 ownership")
        if f.kind == 190:
            n = row["fragment"]
            require(type(n) is int and n >= 0, "fragment ordinal")
            group = lines.setdefault((f.level,row["edge"]),{})
            require(n not in group, "duplicate source fragment")
            group[n] = f.a,f.b
        else:
            require(rd not in titles and row["fragment"] is None and f.label == display_name(names,rd,policy),
                    "duplicate or wrong RD/TYP label")
            titles[rd] = f
    require(set(titles) == {i[0][1] for i in edges.values()}, "named source roads not represented")
    require(set(lines) == {(l,k) for l in (1,2,3) for k in edges}, "missing logical source edge")
    for (level, key), group in lines.items():
        t, _, _ = edges[key][0]
        a, b = (x[:2] for x in t)
        dx, dy = b[0]-a[0], b[1]-a[1]
        require(sorted(group) == list(range(len(group))), "missing fragment")
        ss = [group[i] for i in range(len(group))]
        same_line = lambda p: (2*abs((p[0]-a[0])*dy - (p[1]-a[1])*dx) <= abs(dx)+abs(dy))
        projection = lambda p: (p[0]-a[0])*dx + (p[1]-a[1])*dy
        require(a != b and ss[0][0] == a and ss[-1][1] == b
                and all(c[1]==d[0] for c,d in zip(ss,ss[1:]))
                and all(same_line(p) and same_line(q) and projection(p)<projection(q)
                        for p,q in ss), "disconnected, reversed, altered or invented FEA stroke")
    for rd, f in titles.items():
        ref = next(p for p in refs if p["wire"] == f.value())
        spans = tuple(lines[3,ref["edge"]].values())
        require((f.a, f.b) in spans, "label did not retain two exact source-fragment anchors")
    return len(lines),len(titles)
