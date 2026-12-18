"""Author MAP FACTORY city/road search shards. Detached, non-drivable, NO_GO."""
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import Struct, pack, unpack_from
import argparse
import json
import zipfile

from h5_verify import decode_zip1

H6_SHA = {
    "kharkiv": "fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d",
    "greater": "b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c",
}
ROW = Struct("<BIBII")
MARKERS = dict(CTY=3, RD=4, CL=19, CT=20, RL=21, RT=22)
WIDTHS = dict(CTY=178, RD=60, CL=44, CT=14, RL=61)
LEGACY_PREFIX = b"SIEMENS\0" + bytes(76)
EMPTY_PREFIX = bytes(84)
SEARCH = ("CT", "CL", "RT", "RL")
ATTRIBUTION = "Contains map-derived data © OpenStreetMap contributors, ODbL 1.0."

def digest(data):
    return sha256(data).hexdigest()

def require(flag, error):
    if not flag:
        raise ValueError(error)

def uint(b):
    return int.from_bytes(b, "little")

def prefix_name(data):
    name, _, tail = data.partition(b"\0")
    require(name and not any(tail) and all(32 <= c < 127 for c in name),
            "unreviewed ASCII label or nonzero slot padding")
    return name

def records(data, kind):
    require(type(data) is bytes and 94 <= len(data) <= 4 * 1024 * 1024,
            f"{kind}: bounded logical lab data required")
    expect = LEGACY_PREFIX if kind in ("CTY", "RD") else EMPTY_PREFIX
    require(data[:84] == expect and uint(data[84:86]) == MARKERS[kind]
            and uint(data[90:94]) == len(data), f"{kind}: wrong author-lab header")
    count = uint(data[86:90])
    if kind == "RT":
        require(count == 0, "RT: wrong logical count")
        return data[94:]
    width = WIDTHS[kind]
    require(count > 0 and count * width + 94 == len(data), f"{kind}: wrong record extent")
    return tuple(data[p:p+width] for p in range(94, len(data), width))

def cty_labels(cty):
    out = {}
    for i, row in enumerate(records(cty, "CTY")):
        require(uint(row[:4]) == i and not any(row[4:34] + row[70:]),
                "CTY: ordinal or unsupported geography")
        out[i] = prefix_name(row[34:70])
    require(len(set(out.values())) == len(out), "CTY: ambiguous display label")
    return out

def rd_names(rd, labels):
    names = defaultdict(dict)
    for i, row in enumerate(records(rd, "RD")):
        city, reserved, _, _, dx, dy = unpack_from("<IIiiii", row)
        require(city in labels and not reserved and min(dx, dy) >= 0 and bool(dx or dy),
                "RD: unresolved city, opaque bytes or degenerate bounds")
        name = prefix_name(row[24:])
        require(0 not in name and name not in names[city], "RD: duplicate key within city")
        names[city][name] = i
    return names

def header(kind, count, data):
    return EMPTY_PREFIX + pack("<HII", MARKERS[kind], count, len(data)+94) + data

def trie(names):
    """The earlier H6 singleton-compressed ASCII trie, now shared across city roots."""
    require(names and sorted(set(names)) == list(names), "invalid ASCII trie domain")
    rows = [None]
    def append(i, key, begin, end, depth):
        groups = []
        if end-begin > 1 or not depth:
            for pos in range(begin, end):
                ch = (names[pos] + b"\0")[depth]
                if not groups or ch != groups[-1][0]:
                    groups.append([ch, pos, pos+1])
                else:
                    groups[-1][2] += 1
        ptr = len(rows) if groups else 0
        rows[i] = ROW.pack(key, ptr, len(groups), begin, end-begin)
        rows.extend([None] * len(groups))
        for j, (ch, lo, hi) in enumerate(groups):
            append(ptr+j, ch, lo, hi, depth+1)
    append(0, 42, 0, len(names), 0)
    return b"".join(rows), len(rows)

def compile_shards(cty, rd=None):
    """Never emit a native-shaped CL row without its complete corresponding RT root."""
    labels = cty_labels(cty)
    order = tuple(sorted(labels, key=labels.__getitem__))
    ct, nc = trie(tuple(labels[i] for i in order))
    outputs = {"CT": header("CT", nc, ct)}
    partial_cl = [pack("<I36s", i, labels[i]) for i in order]
    if rd is None:
        return outputs, partial_cl, list(order)
    groups = rd_names(rd, labels)
    require(set(groups) == set(order), "RD has no authored road domain for every city; CL/RT/RL not emitted")
    cl, rt, rl = bytearray(), bytearray(), bytearray()
    first = 0
    for i, row in zip(order, partial_cl, strict=True):
        cl += row + pack("<I", len(rt))
        keys = sorted(groups[i])
        nodes, n = trie(keys)
        rt += pack("<III", first, first+len(keys)-1, n) + nodes
        for key in keys:
            rl += pack("<I3x46s8x", groups[i][key], key)
        first += len(keys)
    outputs.update(CL=header("CL", len(order), cl), RT=header("RT", 0, rt),
                   RL=header("RL", first, rl))
    return outputs, partial_cl, []

def walk_validated(nodes, names):
    """Independent reader: decode each wire field by offset and follow arbitrary sibling spans."""
    require(len(nodes) % 14 == 0 and names, "trie body extent")
    n = len(nodes) // 14
    ranges = {}
    seen = set()
    pending = [(0, b"", 0, len(names), False)]
    while pending:
        i, path, exact_lo, exact_count, terminal = pending.pop()
        require(0 <= i < n and i not in seen, "trie repeated or out-of-range node")
        seen.add(i)
        row = nodes[14*i:14*(i+1)]
        key, child, count, start, size = row[0], uint(row[1:5]), row[5], uint(row[6:10]), uint(row[10:])
        require(size > 0 and (start, size) == (exact_lo, exact_count) and start+size <= len(names),
                "trie range differs from partition")
        require(all(x.startswith(path) for x in names[start:start+size]), "trie byte differs from list")
        if i == 0:
            require(key == 42 and count > 0, "missing root")
        if terminal:
            require(key == 0 and not count and size == 1 and names[start] == path,
                    "false exact-prefix terminal")
        else:
            require(path not in ranges, "ambiguous trie prefix")
            ranges[path] = (start, size)
        if not count:
            require(child == 0 and size == 1, "ambiguous trie leaf")
            continue
        require(not terminal and i < child < n and child+count <= n, "invalid children extent")
        hi = start
        last = -1
        for j in range(child, child+count):
            row_j = nodes[14*j:14*(j+1)]
            ch, at, qty = row_j[0], uint(row_j[6:10]), uint(row_j[10:14])
            require(last < ch and at == hi and qty > 0 and at+qty <= start+size,
                    "children do not partition parent")
            pending.append((j, path+bytes([ch]) if ch else path, at, qty, not ch))
            hi += qty
            last = ch
        require(hi == start+size, "trie gap")
    require(len(seen) == n, "unreachable trie node")
    def lookup(query, exact=False):
        prefix = query
        while prefix not in ranges:
            prefix = prefix[:-1]
        at, count = ranges[prefix]
        return tuple(i for i in range(at, at+count)
                     if (names[i] == query if exact else names[i].startswith(query)))
    expected = defaultdict(list)
    for i, name in enumerate(names):
        require(lookup(name, True) == (i,), "wrong exact name")
        for stop in range(1, len(name)+1):
            expected[name[:stop]].append(i)
    for prefix, rows in expected.items():
        require(lookup(prefix) == tuple(rows), "wrong prefix names")
    return lookup, len(expected)

def verify_shards(outputs, cty, rd=None):
    labels = cty_labels(cty)
    city_order = sorted(labels, key=labels.__getitem__)
    cities = tuple(labels[i] for i in city_order)
    city_query, city_prefixes = walk_validated(b"".join(records(outputs["CT"],"CT")), cities)
    require(not city_query(cities[0] + b"\xff"), "unexpected city query")
    if rd is None:
        require(set(outputs) == {"CT"}, "no road domain: only CT can be checked")
        return {"cities": len(cities), "city_prefixes": city_prefixes, "road_domains": None}
    require(set(outputs) == set(SEARCH), "wrong search member inventory")
    cl, rt, rl, rdrows = (records(data, k) for data,k in (
        (outputs["CL"],"CL"), (outputs["RT"],"RT"), (outputs["RL"],"RL"), (rd,"RD")))
    require(len(cl) == len(cities), "CL extent differs from CTY")
    seen_rd = set()
    last_pos = last_rl = 0
    domains = {}
    key_cities = defaultdict(set)
    for i, row in enumerate(cl):
        city = uint(row[:4])
        name = prefix_name(row[4:40])
        where = uint(row[40:44])
        require(city == city_order[i] and name == cities[i] and where == last_pos and where+12 <= len(rt),
                "CL city identity or RT partition mismatch")
        lo, hi, n = (uint(rt[where+j:where+j+4]) for j in (0,4,8))
        end = where+12+14*n
        require(lo == last_rl and lo <= hi < len(rl) and n > 0 and end <= len(rt), "RT/RL extent mismatch")
        labels_rl = []
        rds = []
        for ref in rl[lo:hi+1]:
            ri, label = uint(ref[:4]), prefix_name(ref[7:53])
            require(ri < len(rdrows) and ri not in seen_rd and not any(ref[4:7]+ref[53:])
                    and uint(rdrows[ri][:4]) == city and prefix_name(rdrows[ri][24:]) == label,
                    "RL references wrong city or RD ordinal")
            seen_rd.add(ri)
            labels_rl.append(label)
            rds.append(ri)
            key_cities[label].add(city)
        require(labels_rl == sorted(set(labels_rl)), "RL city keys duplicated or not sorted")
        lookup, prefixes = walk_validated(rt[where+12:end], tuple(labels_rl))
        require(not lookup(labels_rl[0] + b"\xff"), "unexpected road query")
        domains[name.decode("ascii")] = dict(roads=len(rds), prefixes=prefixes, rt_offset=where,
                                             rl_first=lo, rl_last=hi)
        last_pos, last_rl = end, hi+1
    require(last_pos == len(rt) and last_rl == len(rl) and len(seen_rd) == len(rdrows),
            "unreferenced RT/RL/RD tail")
    return {"cities":len(cities), "city_prefixes":city_prefixes, "road_domains":domains,
            "repeated_keys_in_distinct_cities":sum(len(x)>1 for x in key_cities.values())}

def load_h6(path, profile):
    with path.open("rb") as f:
        data = f.read(8*1024*1024+1)
    require(digest(data) == H6_SHA[profile], f"{profile}: wrong pinned H6 archive")
    with zipfile.ZipFile(BytesIO(data)) as z:
        manifest = json.loads(z.read("H6-MANIFEST.json"))
        cands = manifest["resources"]
        keep = ("CTY", "RD", *SEARCH)
        out = {}
        for key in keep:
            if key in cands:
                b = z.read(cands[key]["path"])
                require(digest(b) == cands[key]["output_sha256"], f"{key}: source bytes changed")
                out[key] = decode_zip1(b)[0] if b.startswith(b"zip\x01") else b
    return out

def h6_experiment(kharkiv, greater):
    city, dual = load_h6(kharkiv,"kharkiv"), load_h6(greater,"greater")
    built, _, _ = compile_shards(city["CTY"], city["RD"])
    require(all(built[k] == city[k] for k in SEARCH), "new writer changes H6 one-city bytes")
    positive = verify_shards(built,city["CTY"],city["RD"])
    draft, partial, unresolved = compile_shards(dual["CTY"])
    positive_dual = verify_shards(draft,dual["CTY"])
    rejected = []
    for text, fn in (
        ("kharkiv road inventory under greater CTY",lambda:compile_shards(dual["CTY"], city["RD"])),
        ("kharkiv search bytes checked under greater CTY",lambda:verify_shards(built,dual["CTY"],city["RD"])),
        ("greater CT checked under kharkiv CTY",lambda:verify_shards(draft,city["CTY"])),
    ):
        try:
            fn()
        except ValueError:
            rejected.append(text)
        else:
            raise ValueError("accepted negative control: " + text)
    report = {"kharkiv":dict(positive,recompiled_exact=sorted(built),logical_sha256={k:digest(v) for k,v in built.items()},
                            source_h6_archive_sha256=H6_SHA["kharkiv"], source_cty_sha256=digest(city["CTY"]),
                            source_rd_sha256=digest(city["RD"])),
              "greater":dict(positive_dual,ct_sha256=digest(draft["CT"]), withheld_members=["CL","RD","RL","RT"],
                             unresolved_rt_city_ordinals=unresolved,source_cty_sha256=digest(dual["CTY"]),
                             source_h6_archive_sha256=H6_SHA["greater"]),
              "rejected":rejected, "not_a_native_acceptance_test":True,"release":"NO_GO", "attribution":ATTRIBUTION}
    return draft["CT"], partial, report

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for f in ("kharkiv","greater","out"):
        ap.add_argument(f,type=Path)
    a = ap.parse_args()
    ct, fragments, report = h6_experiment(a.kharkiv,a.greater)
    a.out.mkdir(exist_ok=False)
    with (a.out/"GREATER.NON_DRIVABLE.ctlogical").open("xb") as f:
        f.write(ct)
    labels = [{"cty_ordinal":uint(r[:4]), "name":prefix_name(r[4:]).decode("ascii"), "rt_offset":None} for r in fragments]
    (a.out/"GREATER-CL-PARTIAL.json").write_text(
        json.dumps({"scope":"DETACHED_LABELS_NOT_CL","cities":labels,"release":"NO_GO",
                    "source_h6_archive_sha256":H6_SHA["greater"],
                    "source_cty_sha256":report["greater"]["source_cty_sha256"],"derived_ct_sha256":digest(ct),
                    "attribution":ATTRIBUTION}, indent=2,sort_keys=True)+"\n",encoding="utf-8")
    s = json.dumps(report,indent=2,sort_keys=True,ensure_ascii=False)+"\n"
    (a.out/"AUTHOR-SEARCH-EVIDENCE.json").write_text(s,encoding="utf-8")
    print(s,end="")

if __name__ == "__main__":
    main()
