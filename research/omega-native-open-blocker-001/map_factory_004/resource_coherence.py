"""MF004 read-only resource identity/coherence. No writer, loader, or native acceptance.

The frozen author archive supplies all eight physical lab resources. Structural
controls use SHA-pinned 7184 and 7188; six more original headers are supported. The CLI prints aggregate checks only; local
counterfactual joins never produce a mixed resource or image.
"""
from argparse import ArgumentParser
from array import array
from collections import Counter
from hashlib import file_digest, sha256
from pathlib import Path
from struct import Struct, unpack_from
from types import ModuleType
from zipfile import ZipFile
import json
import re
import sys
import zlib

BASE = "6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47"
SUBTREE = Path("research/omega-native-open-blocker-001")
PIN_ARCHIVE = "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"
PIN_MANIFEST = "da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad"
PIN_GRAPH = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
DEEP = frozenset(("7184","7188"))
PIN_ISOS = {
    "7178":"6018955b273fb83966e38937f7b5eb84c37072b5e16fb21f62c5335774800811",
    "7182":"7e12d7e15ea10bcd82391eb4367f0e6a9861cdc200557c8d80fa099fdae83a28",
    "7183":"f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6",
    "7185":"ac013b7717698b96147b6c339ef7d75ae61738be0d366a5bd9baf5f8f22ab119",
    "7186":"58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c",
    "7187":"9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7",
    "7184": "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd",
            "7188": "295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb"}
PIN_HELPERS = {
    "genesis_001/resource_paths.py": "730214fa93d4a26ebbfff2da1a57fa522d62ed884275460e0035c774f48abe65",
    "map_factory_003/ATLAS-FEA-GEOMETRY.json": "a7a2373b16c2ca3f6ea87aefeb7dc050d4a6958be9b7a8edbfd9c2c870d816d1",
}
ABCS = ("ABC", "CL", "CT", "CTY", "FEA", "IL", "IOF", "MP0", "PDX", "RD", "RL", "RT")
AUTHOR = frozenset(("CL", "CT", "CTY", "FEA", "MP0", "RD", "RL", "RT"))
BODY = frozenset(("CL", "CT", "CTY", "IL", "IOF", "PDX", "RD", "RL", "RT"))
TABLES = {"CL": (19, 44), "CT": (20, 14), "CTY": (3, 178), "IOF": (21, 6),
          "RD": (4, 60), "RL": (21, 61)}
MODE = {"ABC":4, "CL":1, "CT":1, "CTY":1, "FEA":3, "IL":1, "IOF":1,
        "MP0":2, "PDX":1, "RD":4, "RL":1, "RT":1}
N = Struct("<BIBII")
CL = Struct("<I36sI")
U32 = Struct("<I")
ZONE = re.compile(rb"([a-z]{1,4})\s*=\s*(\d+\.\d+/DB)\s+(\d+)\s+(\d+)\s+([1-4]{50})\s*")
VERSION = re.compile(rb"[0-9]+(?:\.[0-9]+){3}")
ROOT = "H26-METRIC.NON_DRIVABLE/"
KEY_OFFSETS = tuple(100 + 76*g + 40 + 4*i for g, a in enumerate((4,3,2,4)) for i in range(a))


def need(test, detail):
    if not test:
        raise ValueError(detail)


def sha(blob):
    return sha256(blob).hexdigest()


def digest(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def canon(obj):
    return json.dumps(obj, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",",":")).encode()


def unique_json(data):
    def pairs(xs):
        out = dict(xs)
        need(len(xs) == len(out), "duplicate JSON key")
        return out
    def invalid(c):
        raise ValueError("non-finite JSON value")
    return json.loads(data, object_pairs_hook=pairs, parse_constant=invalid)


def pin_helper(repo, rel):
    path = repo/SUBTREE/rel
    b = path.read_bytes()
    need(sha(b) == PIN_HELPERS[rel], "unreviewed helper revision: " + rel)
    return b


def helpers(repo):
    h = ModuleType("mf004_pinned_resource_paths")
    exec(compile(pin_helper(repo, "genesis_001/resource_paths.py"), "pinned-resource-paths", "exec"), vars(h))
    return h


def text_slot(buf, pos):
    need(pos+16 <= len(buf), "short bounded text slot")
    return buf[pos:pos+16].split(b"\0", 1)[0]


def terminator(buf, pos, end):
    cut = buf.find(b"\0", pos, end)
    need(cut >= pos, "missing bounded terminator")
    return cut


def zip1(buf, *, author=False):
    need(len(buf) >= 24, "short ZIP1")
    tag, step, size, top = unpack_from("<4s3I",buf)
    need(tag == b"zip\1" and step == 3072 and 94 <= size <= 180*2**20, "ZIP1 framing")
    n = (size+step-1)//step
    p = 16 + 4*(n+1)
    need(p <= len(buf), "short ZIP1 directory")
    points = unpack_from(f"<{n+1}I",buf,16)
    need(points[0] == p and points[-1] == len(buf), "ZIP1 directory extent")
    stored_max = 0
    out = bytearray()
    for k,(lo,hi) in enumerate(zip(points,points[1:])):
        want = min(step,size-k*step)
        need(p <= lo < hi <= len(buf) and hi-lo <= step*2, "ZIP1 block extent")
        stored_max = max(stored_max, hi-lo)
        b = buf[lo:hi]
        if len(b) == want:
            need(not author, "ambiguous raw page outside authored profile")
        else:
            d = zlib.decompressobj()
            try:
                b = d.decompress(b, want+1)
            except zlib.error as e:
                raise ValueError("ZIP1 block decode") from e
            need(d.eof and not d.unused_data and not d.unconsumed_tail and len(b) == want, "ZIP1 block boundary")
        out.extend(b)
    need(len(out) == size and (not author or top == stored_max), "ZIP1 logical size or authored span maximum")
    return bytes(out),n


def stock_meta(toc,zone):
    items = {}
    for line in toc.splitlines():
        if b":" not in line:
            continue
        k,v = (v.strip() for v in line.split(b":",1))
        need(k not in items, "duplicate TOC field")
        items[k] = v
    m = ZONE.fullmatch(zone)
    need(m is not None and {b"db",b"Version",b"Volume"} <= items.keys(),"ZONE/TOC shape")
    stem, desc, avail, serial, modes = m.groups()
    db = items[b"db"].split(b"(",1)[0].strip().upper()
    ver = items[b"Version"]
    vol = items[b"Volume"]
    need(stem.upper() == db and VERSION.fullmatch(ver) and vol.startswith(b"CD_") and serial.endswith(vol[3:]),
         "ZONE/TOC region or serial mismatch")
    return {"stem": stem.decode("ascii").upper(), "token": db+ver.replace(b".",b"",2),
            "mode_tail": modes, "volume": vol.decode("ascii"),
            "prefix_sha256": sha(zone[:77]), "zone_sha256": sha(zone), "toc_sha256": sha(toc)}


def directories(f,h,total):
    views = {}
    for block in range(16,64):
        d = h.at(f,block*2048,2048,total)
        need(d[1:7] == b"CD001\1", "malformed ISO descriptor")
        if d[0] == 255:
            break
        if d[0] not in (1,2):
            continue
        variant = "PVD" if d[0] == 1 else "Joliet"
        encoding = "ascii" if d[0] == 1 else "utf-16-be"
        need(variant not in views and h.both(d,128,2) == 2048 and
             (d[0] != 2 or d[88:91] in (b"%/@",b"%/C",b"%/E")), "unreviewed ISO namespace")
        _,rec = h.directory_record(d[156:156+d[156]],total)
        root = h.directory(f,rec,total,encoding)
        db = h.directory(f,root["DB"][1],total,encoding)
        views[variant] = {k:v[1] for k,v in db.items()} | {"ROOT:CDROM.TOC": root["CDROM.TOC"][1]}
    else:
        raise ValueError("missing ISO descriptor terminator")
    need(views.keys() == {"PVD","Joliet"} and views["PVD"] == views["Joliet"], "PVD/Joliet extent mismatch")
    return views["PVD"]


def fixed(tag,b):
    typ,n,extent = unpack_from("<HII",b,84)
    code,width = TABLES[tag]
    need(typ == code and len(b) == 94 + width*n and n > 0 and
         extent == (len(b)-94 if tag == "IOF" else len(b)), tag+" fixed extent/domain")
    return n


def text_projection(name,b):
    return {f"slot{off}": {"sha256_visible_text": sha(text_slot(b,off)), "empty": not text_slot(b,off)}
            for off in (32,48,64)} if name != "FEA" else {
        "bounded_prefix92_sha256": sha(b[:92]), "zero_header_prefix88": not any(b[:88])}


def labels_cty(b):
    n = fixed("CTY",b)
    allv = []
    full = []
    for i in range(n):
        p = 94+178*i
        need(U32.unpack_from(b,p)[0] == i,"CTY self ordinal differs")
        label = b[p+34:p+70].split(b"\0",1)[0]
        allv.append(label)
        full.append(sha(b[p:p+178]))
    return allv,full


def group_header(rt,p,nrl):
    # CL stores a body-relative RT group offset. Offset zero is real on stock.
    need(0 <= p <= len(rt)-106,"CL points outside RT")
    p += 94
    lo,hi,n = unpack_from("<III",rt,p)
    end = p+12+14*n
    need(n and 0 <= lo <= hi < nrl and end <= len(rt),"RT group interval")
    return lo,hi,n,end


def nodes_shape(b,p,count,domain):
    # Check bounds only; full author lookup additionally tests node/leaf traversal.
    good = 0
    for i,(key,first,n,lo,span) in enumerate(N.iter_unpack(memoryview(b)[p:p+14*count])):
        good += int(0 <= lo < lo+span <= domain and
                    (not n or i < first <= first+n <= count))
    return good


def cstr(x):
    return x.split(b"\0",1)[0]


def find_node(table, start, n, labels, key):
    i=j=0
    for _ in range(len(key)+2):
        _,child,nchild,lo,span = N.unpack_from(table,start+14*i)
        need(0 <= lo < lo+span <= len(labels),"trie escapes caller domain")
        if not nchild:
            need(span == 1 and child == 0,"unexpected authored trie terminal")
            return lo if labels[lo] == key else None
        need(i < child <= child+nchild <= n,"trie escapes child domain")
        b = key[j] if j < len(key) else 0
        matches = [k for k in range(child,child+nchild) if table[start+14*k] == b]
        need(len(matches) <= 1,"duplicate trie edge")
        if not matches:
            return None
        i = matches[0]
        j += bool(b)
    raise ValueError("trie did not terminate")


def search_links(logical, cities, *, author=False):
    rd,rl,rt,cl,ct = (logical[t] for t in ("RD","RL","RT","CL","CT"))
    nrd,nrl,ncl,nct = (fixed(tag,logical[tag]) for tag in ("RD","RL","CL","CT"))
    rt_h = unpack_from("<HII",rt,84)
    need(rt_h == (22,0,len(rt)) and len(ct) == 94+14*nct,"CT/RT table envelope")
    tallies = Counter(rd_rows=nrd, rl_rows=nrl, cl_rows=ncl, ct_nodes=nct)
    rd_cty = array("I",(i[0] for i in Struct("<I56x").iter_unpack(memoryview(rd)[94:])))
    need(rd_cty.itemsize == 4 and len(rd_cty) == nrd,"RD ordinal vector")
    tallies["rd_cty_in_range"] = sum(city < len(cities) for city in rd_cty)
    rl_rd = array("I",(i[0] for i in Struct("<I57x").iter_unpack(memoryview(rl)[94:])))
    tallies["rl_rd_in_range"] = sum(road < nrd for road in rl_rd)
    tallies["ct_nodes_in_cl_domain"] = nodes_shape(ct,94,nct,ncl)
    cl_records = list(CL.iter_unpack(memoryview(cl)[94:]))
    groups = {}
    for c,label,p in cl_records:
        tallies["cl_cty_in_range"] += c < len(cities)
        tallies["cl_cty_label_exact"] += c < len(cities) and cstr(label) == cities[c]
        try:
            interval = group_header(rt,p,nrl)
        except ValueError:
            tallies["cl_rt_out_of_range_or_invalid_group"] += 1
        else:
            tallies["cl_rt_valid_group"] += 1
            groups[p] = interval
    tallies["distinct_rt_groups_referenced"] = len(groups)
    if author:
        need(tallies["rd_cty_in_range"] == nrd and tallies["rl_rd_in_range"] == nrl and
             tallies["ct_nodes_in_cl_domain"] == nct and tallies["cl_cty_label_exact"] == ncl and
             tallies["cl_rt_valid_group"] == ncl,"authored search ordinal or label mismatch")
        rl_labels = [cstr(rl[94+61*i+7:94+61*i+53]) for i in range(nrl)]
        rd_labels = [cstr(rd[94+60*i+24:94+60*i+60]) for i in range(nrd)]
        cl_names = [cstr(r[1]) for r in cl_records]
        need(len(set(cl_names)) == ncl and nrl == nrd,"authored domain count/duplicates")
        visited = set()
        names_by_city = []
        cursor = 94
        rl_cursor = 0
        for i,(city,name,at) in enumerate(cl_records):
            need(find_node(ct,94,nct,cl_names,cstr(name)) == i,"authored CT →CL traversal")
            lo,hi,n,end = groups[at]
            labels = rl_labels[lo:hi+1]
            need(cursor == at+94 and lo == rl_cursor and len(set(labels)) == len(labels) and
                 nodes_shape(rt,at+106,n,len(labels)) == n, "authored grouped RT or RL extent")
            cursor=end
            rl_cursor=hi+1
            names_by_city.append(set(labels))
            for j,label in enumerate(labels):
                need(find_node(rt,at+106,n,labels,label) == j,"authored RT →RL traversal")
                k = rl_rd[lo+j]
                need(k not in visited and rd_cty[k] == city and rd_labels[k] == label,
                     "authored RL →RD cross-city or label disagreement")
                visited.add(k)
        need(len(visited) == nrd and cursor == len(rt) and rl_cursor == nrl,"author search incomplete")
        tallies["authored_rd_resolved_via_exact_city_and_street"] = len(visited)
        tallies["authored_same_stem_cross_city"] = len(set.intersection(*names_by_city))
    return dict(tallies)


def poi_links(pdx, city, foreign):
    need(unpack_from("<HII",pdx,84) == (26,0,0) and len(pdx) >= 158,"PDX family")
    fields = unpack_from(">6i10I",pdx,94)
    i1_n,i1,n,data1,_,i2 = fields[8:14]
    need(0 < i1_n and 158 <= i1 < data1 < i2 <= len(pdx) and
         i1+12*i1_n == data1,"PDX primary envelope")
    labels,records = city
    donor_labels,donor_records = foreign
    cnt = Counter()
    for j in range(i1_n):
        key,num,off = unpack_from(">III",pdx,i1+12*j)
        stop = data1 + unpack_from(">I",pdx,i1+12*(j+1)+8)[0] if j+1 < i1_n else i2
        p = data1+off
        need((j or p == data1) and num > 0 and data1 <= p < stop <= i2,"PDX primary bucket bounds")
        cnt["primary_buckets"] += 1
        cnt["primary_bucket_keys_in_cty_domain"] += key < len(labels)
        first=None
        lo,hi=len(labels),-1
        for _ in range(num):
            p = terminator(pdx,p,stop)+1                  # name
            p = terminator(pdx,p,stop)+1                   # address text
            need(p+8 <= stop,"PDX city-key extent")
            ck = unpack_from(">I",pdx,p+4)[0]
            p += 8
            q = terminator(pdx,p,stop)
            name = pdx[p:q]
            p = terminator(pdx,q+1,stop)+21               # optional phone + 20 byte suffix
            need(p <= stop and ck < len(labels),"PDX row key →CTY ordinal")
            first = ck if first is None else first
            lo = min(lo,ck)
            hi = max(hi,ck)
            cnt["primary_rows_bound_to_cty_ordinal"] += 1
            cnt["primary_rows_whose_ordinal_differs_from_bucket_key"] += ck != key
            owner_match = name == labels[ck] or name == labels[ck].split(b",",1)[0]
            cnt["original_city_label_exact_or_before_comma"] += owner_match
            cnt["mixed_cty_ordinal_in_range"] += ck < len(donor_labels)
            if ck < len(donor_labels):
                lmatch = name == donor_labels[ck] or name == donor_labels[ck].split(b",",1)[0]
                cnt["mixed_cty_label_exact_or_before_comma"] += lmatch
                cnt["mixed_cty_same_full_record_hash"] += records[ck] == donor_records[ck]
                cnt["mixed_label_match_but_different_full_record"] += lmatch and records[ck] != donor_records[ck]
        need(p == stop,"PDX unused primary bucket bytes")
        cnt["primary_bucket_key_equals_first_row_ordinal"] += key == first
        cnt["primary_bucket_key_equals_minimum_row_ordinal"] += key == lo
        cnt["primary_bucket_row_ordinal_span_contains_multiple_cities"] += lo != hi
    need(cnt["primary_rows_bound_to_cty_ordinal"] == n,"PDX primary declared count")
    return dict(cnt)


def intersections(iof,il,nrd):
    need(fixed("IOF",iof) == nrd and len(il) >= 94,"IOF owner domain")
    code,n,b = unpack_from("<HII",il,84)
    need(code == 20 and b == len(il)-94,"IL body extent")
    explicit=implicit=rows=0
    p=94
    for owner,(start,mode) in enumerate(Struct("<IH").iter_unpack(memoryview(iof)[94:])):
        if start == 0:
            need(mode & 0x8000,"zero IL pointer without implicit bit")
            implicit += 1
            continue
        need(start == p and 2 <= mode < 0x8000,"IOF span not matching next IL record")
        explicit += 1
        used = set()
        for _ in range(mode):
            need(p+12 < len(il),"short IL record")
            target = U32.unpack_from(il,p)[0]
            need(target < nrd and target != owner and target not in used,"IL target does not resolve RD")
            used.add(target)
            q = terminator(il,p+11,min(p+57,len(il)))
            need(q > p+11,"empty IL label")
            p = q+1
            rows += 1
    need(p == len(il) and rows == n and explicit+implicit == nrd,"IL pointer coverage or declared rows")
    return dict(rds=nrd, explicit_owners=explicit, implicit_owners=implicit, explicit_targets_in_rd=rows)


def zip1_head(f,h,off,length,total):
    prefix=h.at(f,off,24,total)
    tag,step,logical=unpack_from("<4sII",prefix,0)
    need(tag==b"zip\1" and step==3072 and logical>=114,"unreviewed original ZIP1 header")
    n=(logical+step-1)//step
    p,q=unpack_from("<II",prefix,16)
    need(p==16+4*(n+1) and p < q <= length and q-p <= step*2,"original ZIP1 first page bounds")
    b=h.at(f,off+p,q-p,total)
    want=min(step,logical)
    if len(b)!=want:
        d=zlib.decompressobj()
        b=d.decompress(b,want+1)
        need(len(b)==want and d.eof and not d.unused_data and not d.unconsumed_tail,"original ZIP1 first page decode")
    return b[:114],n,logical


def file_extent_sha(f,off,n):
    f.seek(off)
    digest=sha256()
    while n:
        b=f.read(min(2**20,n))
        need(bool(b),"short framed input")
        digest.update(b)
        n-=len(b)
    return digest.hexdigest()


def original(repo, idnum, path):
    need(idnum in PIN_ISOS,"only reviewed original maps; no update images")
    h = helpers(repo)
    with path.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest() == PIN_ISOS[idnum],"original disc SHA mismatch")
        total = path.stat().st_size
        ds = directories(f,h,total)
        zloc=ds["ZONE.CFG"]
        tloc=ds["ROOT:CDROM.TOC"]
        need(not zloc[2] and not tloc[2] and zloc[1] <= 1024 and tloc[1] <= 4096,"metadata file extent")
        m = stock_meta(h.at(f,*tloc[:2],total),h.at(f,*zloc[:2],total))
        need(m["volume"] == "CD_"+idnum,"disc tag mismatch")
        result = {}
        bodies = {}
        heads = {}
        for k in ABCS:
            slot, = (i for i,name in h.NR.items() if k == name)
            mode = m["mode_tail"][slot]-48
            need(mode == MODE[k],"original mode profile differs")
            selected = m["stem"]+("" if mode == 4 else "Z")+"."+k
            off,n,isdir=ds[selected]
            need(not isdir and 94 <= n <= 256*2**20,"resource extent")
            env="ZIP1" if h.at(f,off,4,total)==b"zip\1" else "DIRECT"
            need(env == ("ZIP1" if mode == 1 else "DIRECT"),"path-mode/envelope discrepancy")
            if idnum in DEEP and k in BODY:
                raw=h.at(f,off,n,total)
                phys=sha(raw)
                d,np=zip1(raw) if env=="ZIP1" else (raw,0)
                bodies[k]=d
                length=len(d)
            else:
                phys=file_extent_sha(f,off,n)
                d,np,length=zip1_head(f,h,off,n,total) if env=="ZIP1" else (h.at(f,off,min(n,114),total),0,n)
            heads[k]=d[:114]
            fmt=text_slot(d,64)
            same_label=text_slot(d,48)==m["token"]
            need(same_label == (k != "FEA"),"type-specific edition projection disagrees")
            result[k]={"physical_sha256":phys,"physical_bytes":n,"logical_bytes":length,
                       "has_z_suffix":mode != 4,"mode":mode,"wire_envelope":env,"zip1_pages":np,
                       "stem_matches_zone_and_toc":True,"edition_slot48_matches_toc":same_label,
                       "format_slot64":fmt.decode("ascii")}
        return m,result,bodies,heads


def author_archive(path):
    need(digest(path) == PIN_ARCHIVE, "wrong frozen MF002 input archive")
    with ZipFile(path) as z:
        names = z.namelist()
        need(len(set(names)) == len(names), "ambiguous archive member")
        raw = z.read(ROOT+"H26-MAP-FACTORY-002-MANIFEST.json")
        need(sha(raw) == PIN_MANIFEST, "wrong frozen MF002 manifest")
        m = unique_json(raw)
        need(m["release"] == "NO_GO" and m["physical_files"] == 8 and
             all(m[k] is False for k in ("native_accepted","drivable","installable","live_provider_claim","iso_created")) and
             set(m["resources"]) == AUTHOR and m["mp0_sha256"] == PIN_GRAPH, "unsafe baseline manifest")
        resources = {}
        for k,t in m["resources"].items():
            p=Path(t["file"])
            need(p.parts == ("disabled",p.name) and ".NON_DRIVABLE." in p.name and
                 t["bound_to_mp0_sha256"] == PIN_GRAPH, "resource path or graph revision mismatch")
            info = z.getinfo(ROOT+t["file"])
            need(info.file_size == t["bytes"] and info.file_size <= 2**24, "archive member count")
            b = z.read(info)
            need(sha(b) == t["sha256"], "archive member SHA mismatch")
            resources[k] = b
        need(sha(resources["MP0"]) == PIN_GRAPH, "wrong frozen graph")
        return m,resources


def graph_rd(mp0,nrd):
    count = U32.unpack_from(mp0,86)[0]
    need(count == 82 and unpack_from("<H",mp0,112)[0] == count,"unexpected lab catalogue")
    s5_count=s7_count=0
    rds = set()
    last = 114+28*count
    for p in range(count):
        off,raw,stored = unpack_from("<IHH",mp0,114+24*p+16)
        need(last == off and 46 <= raw <= 65535 and 0 < stored <= raw and off+stored <= len(mp0),
             "MP0 parcel extent")
        b=mp0[off:off+stored]
        if stored != raw:
            d=zlib.decompressobj()
            try:
                b=d.decompress(b,raw+1)
            except zlib.error as e:
                raise ValueError("MP0 parcel decode") from e
            need(len(b)==raw and d.eof and not d.unused_data and not d.unconsumed_tail,"MP0 parcel framing")
        last=off+stored
        h=unpack_from("<22H",b)
        n5=h[11]
        a,n7,end,n8,z,n9 = h[14:20]
        need(h[10]+14*n5 == h[12] and a+7*n7 == end == z == h[20] and n8 == n9 == 0,"S5/S7/S8/S9 extent")
        s5_count += n5
        s7_count += n7
        prev=-1
        for edge,typ,rdi in Struct("<HBI").iter_unpack(memoryview(b)[a:end]):
            need(prev < edge < n5 and typ == 0 and rdi < nrd,"S7 owner or RD domain")
            prev=edge
            rds.add(rdi)
    need(last==len(mp0) and len(rds)==nrd and (s5_count,s7_count)==(116090,44204),
         "author graph counts/coverage")
    return dict(parcels=count,physical_s5=s5_count,physical_s7=s7_count,distinct_rds=len(rds))


def detached_probes(resources, receipt, mp0, fea):
    """Check deltas only. No changed bytes emitted, no new revision adoption."""
    checks = {}
    if mp0 is not None:
        need(len(mp0) == 94,"MP0 control must be a 94-byte detached prefix, not a complete map")
        ref = resources["MP0"][:94]
        changed = [i for i,(a,b) in enumerate(zip(ref,mp0,strict=True)) if a != b]
        need(changed and all(64 <= i < 80 for i in changed),"MP0 probe changes reviewed owner/payload metadata extent")
        checks["MP0"]={"detached_prefix_sha256":sha(mp0),"only_plus64_changed":True,
                       "plus48_remains_empty":not text_slot(mp0,48),
                       "only_prefix_probed":True,"ready_to_bind_as_resource":False}
    if fea is not None:
        ref=resources["FEA"]
        need(len(fea) == len(ref),"FEA probe length drift")
        allowed = {i for p in KEY_OFFSETS for i in range(p,p+4)} | set(range(80))
        diff = [i for i,(a,b) in enumerate(zip(ref,fea,strict=True)) if a != b]
        keys = [unpack_from(">I",fea,p)[0] for p in KEY_OFFSETS]
        need(all(i in allowed for i in diff) and keys == receipt["output"]["disabled_scale_keys"],
             "FEA probe changed non-header/non-scale data or lost proven scale keys")
        checks["FEA"]={"detached_probe_sha256":sha(fea),"scale_keys_match_MF003":True,
                       "header_0_79_bytes_changed":sum(i<80 for i in diff),
                       "directory_and_cell_bytes_preserved":True,
                       "ready_to_bind_as_resource":False}
    return checks


def compare_roles(originals):
    all_cases = Counter()
    per_type = {}
    for k in ABCS:
        c = Counter()
        for src in sorted(originals):
            for donor in sorted(originals):
                if src == donor:
                    continue
                sm,sr,_,sh = originals[src]
                dm,dr,_,dh = originals[donor]
                c["directed_same_name_payload_swaps_not_written"] += 1
                c["selected_mode_and_envelope_unchanged"] += (
                    sr[k]["mode"] == dr[k]["mode"] and sr[k]["wire_envelope"] == dr[k]["wire_envelope"])
                c["visible_slot32_and_slot64_do_not_detect"] += (
                    text_slot(sh[k],32)==text_slot(dh[k],32) and text_slot(sh[k],64)==text_slot(dh[k],64))
                if k == "FEA":
                    c["first92_identical_in_wrong_edition"] += sh[k][:92]==dh[k][:92]
                else:
                    c["recipient_toc_projection_detects_swap"] += text_slot(dh[k],48)!=sm["token"]
                # The source/owner digest is an independent research pin, not stock admission.
                c["independently_pinned_physical_bytes_detect_swap"] += (
                    sr[k]["physical_sha256"]!=dr[k]["physical_sha256"])
        per_type[k] = dict(c)
        all_cases.update(c)
    shared = len({r[0]["mode_tail"] for r in originals.values()})
    return {"case_totals":dict(all_cases),"by_payload_type":per_type,
            "distinct_zone_mode_vectors":shared,
            "mode_vector_is_not_region_identity":shared < len(originals),
            "same_name_hypothesis_only":True,
            "native_swap_or_registration_executed":False}


def authored(repo,archive,mp0_probe,fea_probe):
    m,raw = author_archive(archive)
    doc = {}
    rows = {}
    for k in ABCS:
        if k not in raw:
            rows[k] = {"status":"absent_in_pinned_manifest","startup_required":"unestablished"}
            continue
        buf=raw[k]
        d,n = zip1(buf,author=True) if MODE[k]==1 else (buf,0)
        doc[k]=d
        if k!="FEA":
            need(not text_slot(d,48) and not text_slot(d,64),"pinned author metadata drift")
        rows[k]={"status":"frozen_offline_bytes_verified","physical_sha256":sha(buf),
                 "logical_sha256":sha(d),"zip1_pages":n,"type_specific_projection":text_projection(k,d),
                 "live_provider_reads":0}
    anchors={"ZONE.CFG":{"status":"absent_in_pinned_manifest","completeness_or_author_region_identifier":"unproven"},
             "CDROM.TOC":{"status":"not_a_member_of_pinned_manifest","note":"not the optical TOC"}}
    keys=search_links(doc,labels_cty(doc["CTY"])[0],author=True)
    rd=graph_rd(raw["MP0"],keys["rd_rows"])
    a=unique_json(pin_helper(repo,"map_factory_003/ATLAS-FEA-GEOMETRY.json"))
    need(a["input_sha256"]["MP0"]==PIN_GRAPH and a["input_sha256"]["FEA"]==sha(raw["FEA"]) and
         a["input_sha256"]["rebound_crosswalk"]==m["rebound_crosswalk_sha256"] and
         a["observations"]["all_L0_multiset_exact"] is True, "prior FEA geometry evidence does not bind")
    maplink={"evidence_scope":"pinned MF003 offline L0 coordinate multiset; no pixel or region identity",
             "exact_logical_s5":a["observations"]["exact_logical_s5"],
             "evidence_sha256":PIN_HELPERS["map_factory_003/ATLAS-FEA-GEOMETRY.json"]}
    return {"physical_archive_sha256":PIN_ARCHIVE,"manifest_sha256":PIN_MANIFEST,"graph_sha256":PIN_GRAPH,
            "by_resource":rows|anchors,"ct_cl_cty_rt_rl_rd_join":keys,"mp0_s7_rd_join":rd,
            "mp0_fea_l0_geometry_relation":maplink,
            "detached_probe_scope":detached_probes(raw,a,mp0_probe,fea_probe),
            "pdx_cty_join":"blocked_no_authored_pdx","iof_il_join":"blocked_no_authored_iof_il",
            "edition48_link":"not_populated_not_equal_valid","native_open_or_registration":False}


def run(repo,archive,orig, *, mp0_probe=None, fea_probe=None):
    ids=[x[0] for x in orig]
    need(len(ids)==len(set(ids)) and DEEP <= set(ids) <= PIN_ISOS.keys(),"need distinct 7184 and 7188; other reviewed map discs are optional")
    stocks={i:original(repo,i,p) for i,p in sorted(orig)}
    out={}
    cities={i:labels_cty(data[2]["CTY"]) for i,data in stocks.items() if i in DEEP}
    for i,(meta,resources,bodies,heads) in stocks.items():
        item={"stock_iso_sha256":PIN_ISOS[i],"namespace_extents_pvd_joliet_equal":True,
              "resources":resources,"zone_and_toc":{k:v for k,v in meta.items() if not isinstance(v,bytes)},
              "edition48_nonempty_projection_sha256":sha(meta["token"]),
              "zone_mode_vector_sha256":sha(meta["mode_tail"]),
              "body_links_scope":"headers_only"}
        if i in DEEP:
            j,=DEEP-{i}
            search=search_links(bodies,cities[i][0])
            item.update(body_links_scope="full_selected_search_PDX_IOF_IL",
                        search_reference_shapes_observed=search,
                        poi_cty_primary=poi_links(bodies["PDX"],cities[i],cities[j]),
                        iof_il_rd=intersections(bodies["IOF"],bodies["IL"],search["rd_rows"]))
        out[i]=item
    return {"schema":"omega-mf004-read-only-resource-coherence-v1","base_commit":BASE,"release":"NO_GO",
            "authored":authored(repo,archive,mp0_probe,fea_probe),"stock_originals":out,
            "same_type_cross_edition_negative_controls":compare_roles(stocks),
            "live_region_registration":"not_executed",
            "profiles_are_not_minimum_native_requirements":True,
            "no_images_or_resource_files_written":True,
            "runtime_native_acceptance":False}


def exact_probe(value):
    if value is None:
        return None
    pin,name=value.split("=",1)
    p=Path(name)
    need(re.fullmatch(r"[a-f0-9]{64}",pin) is not None and p.stat().st_size<=2**24,"invalid detached input pin or size")
    b=p.read_bytes()
    need(sha(b)==pin,"wrong detached probe SHA")
    return b


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("repo",type=Path)
    p.add_argument("archive",type=Path)
    p.add_argument("originals",nargs="+",metavar="ID=ISO")
    p.add_argument("--mp0-probe",metavar="SHA256=PREFIX94")
    p.add_argument("--fea-probe",metavar="SHA256=DISABLED_FEA")
    a=p.parse_args()
    result=run(a.repo,a.archive,[(i,Path(s)) for i,s in (x.split("=",1) for x in a.originals)],
               mp0_probe=exact_probe(a.mp0_probe),fea_probe=exact_probe(a.fea_probe))
    print(json.dumps(result,indent=2,sort_keys=True))


if __name__ == "__main__":
    main()
