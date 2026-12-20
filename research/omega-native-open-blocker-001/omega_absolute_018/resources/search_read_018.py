"""Independent bounded CT/CL/RT/RL host reader for the authored lab profile.

Accepts only explicitly disabled Road017-compatible edition framing. The
four wire members cannot establish edition identity on their own: preserve
the caller's full road identity, exact RD/CTY inputs and seam map in the
integrator's receipts. This is neither a native file open nor a release check.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
import struct
import zlib

HEADER = 94
STEP = 3072
CAP = 1 << 20
NODE = struct.Struct("<BIBII")
ROLES = frozenset(("CT", "CL", "RT", "RL"))
NAMES = {r: f"{r}.NON_DRIVABLE.zip1" for r in sorted(ROLES)}
PIN17 = "c3709e9bae34c5bfd4bd063459927464c3f49d484212e68ba56340a38d6f2ec8"


def need(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return sha256(data).hexdigest()


def legacy():
    """Bound the previously independent road/name reader, not a writer."""
    import pack_read_017 as r
    need(sha(Path(r.__file__).read_bytes()) == PIN17, "changed base 017 reader")
    return r


def text_slot(raw, *, allow_empty=False):
    plain, _, tail = raw.partition(b"\0")
    need(not any(tail) and (allow_empty or plain)
         and re.fullmatch(br"[A-Z0-9 ]*", plain), "noncanonical search label")
    return plain


def envelope(raw, role, common):
    need(type(raw) is bytes and HEADER <= len(raw) <= CAP and raw[:84] == common,
         f"{role}: wrong disabled road edition or extent")
    actual, n, extent = struct.unpack_from("<HII", raw, 84)
    kind = dict(CT=20, CL=19, RT=22, RL=21, CTY=3, RD=4, TYP=1)[role]
    need(actual == kind and len(raw) == extent and (n == 0 if role == "RT" else n > 0),
         f"{role}: ordinary marker, count or logical extent")
    return n, raw[HEADER:]


@dataclass(frozen=True)
class Sources:
    common: bytes
    cities: tuple
    names: tuple
    city_of_rd: tuple
    heads_by_rd: tuple
    source_keys_by_rd: tuple
    inputs: dict


def sources(road, logical_rd, logical_cty, logical_typ=None):
    r = legacy()
    common = r.common_prefix(road)
    graph = r.named_graph(road)
    count, body = envelope(logical_cty, "CTY", common)
    need(count <= 128 and len(body) == 178 * count, "CTY records outside supported edition")
    cities = []
    for i in range(count):
        row = body[178*i:178*(i+1)]
        need(int.from_bytes(row[:4], "little") == i and not any(row[4:34] + row[110:]),
             "CTY order or unsupported metadata")
        cities.append(text_slot(row[34:110]))
    need(len(set(cities)) == len(cities), "ambiguous CTY labels")

    count, body = envelope(logical_rd, "RD", common)
    need(count == len(road["roads"]) and len(body) == 60 * count, "RD exact road domain")
    suffixes = tuple(dict.fromkeys(row["suffix"].encode("ascii") for row in road["roads"]))
    if logical_typ is not None:
        n, styles = envelope(logical_typ, "TYP", common)
        need(n == len(suffixes) and len(styles) == n*54, "TYP exact suffix domain")
        for i, x in enumerate(suffixes):
            row = styles[54*i:54*(i+1)]
            need(not any(row[:13]) and text_slot(row[13:], allow_empty=True) == x,
                 "TYP suffix disagrees with road source")
    city_of_rd, names, physical, source_keys = [], [], [], []
    for i in range(count):
        row = body[60*i:60*(i+1)]
        k = int.from_bytes(row[:4], "little")
        typ = int.from_bytes(row[5:7], "little")
        spec = road["roads"][i]
        name = text_slot(row[24:])
        need(k < len(cities) and not row[4] and not row[7] and typ < len(suffixes)
             and suffixes[typ] == spec["suffix"].encode("ascii")
             and name == spec["stem"].encode("ascii"), "RD name/owner/suffix outside exact domain")
        names.append(graph["street_names"][i].encode("ascii"))
        need(len(names[-1]) <= 45, "no proof for truncating authored road name")
        city_of_rd.append(k)
        edges = [(key, e) for key, e in graph["edges"].items() if e["rd"] == i]
        need(edges, "RD without an exact physical S7 owner")
        xy = [p["typed_xyz"][:2] for _, e in edges for p in e["ends"]]
        left, bottom = min(p[0] for p in xy), min(p[1] for p in xy)
        right, top = max(p[0] for p in xy), max(p[1] for p in xy)
        need(struct.unpack_from("<4i", row, 8) == (left,bottom,right-left,top-bottom),
             "RD extent does not enclose its exact S7 edges")
        physical.append(tuple(sorted(key for key,_ in edges)))
        source_keys.append(tuple(sorted((e["part"],e["edge"],tuple(
            (p["node"],tuple(p["typed_xyz"])) for p in e["ends"])) for _,e in edges)))
    need(len(set(zip(city_of_rd,names,strict=True))) == count, "ambiguous road name within city")
    inputs = {"RD":sha(logical_rd), "CTY":sha(logical_cty)}
    if logical_typ is not None:
        inputs["TYP"] = sha(logical_typ)
    return Sources(common,tuple(cities),tuple(names),tuple(city_of_rd),
                   tuple(physical),tuple(source_keys),inputs)


def unpack_physical(wire):
    need(type(wire) is bytes and 24 < len(wire) <= CAP+4*(CAP//STEP+2)+16
         and wire[:4] == b"zip\x01", "bad ZIP1 physical framing")
    step,total,peak = struct.unpack_from("<III",wire,4)
    need(step == STEP and HEADER <= total <= CAP and 0 < peak <= step, "bad ZIP1 fields")
    n = (total+STEP-1)//STEP
    start = 16+4*(n+1)
    need(start < len(wire), "short ZIP1 table")
    spans = struct.unpack_from(f"<{n+1}I", wire, 16)
    need(spans[0] == start and spans[-1] == len(wire), "bad ZIP1 boundary")
    out = []
    sizes = []
    for i,(a,b) in enumerate(zip(spans,spans[1:])):
        n_expected = min(STEP,total-i*STEP)
        sizes.append(b-a)
        need(0 < sizes[-1] <= n_expected, "bad ZIP1 block span")
        chunk = wire[a:b]
        if len(chunk) != n_expected:
            dec = zlib.decompressobj()
            try:
                chunk = dec.decompress(chunk, n_expected+1)
            except zlib.error as e:
                raise ValueError("bad ZIP1 zlib block") from e
            need(dec.eof and not dec.unused_data and not dec.unconsumed_tail,
                 "bad ZIP1 DEFLATE end")
        need(len(chunk) == n_expected, "bad ZIP1 logical span")
        out.append(chunk)
    need(max(sizes) == peak, "bad ZIP1 max block")
    return b"".join(out), len(sizes)


def trie_read(body, expected):
    """Visit and validate all physical nodes before following any query."""
    need(bool(expected) and bool(body) and len(body)%14 == 0,
         "empty or partial search nodes")
    nodes = tuple(NODE.iter_unpack(body))
    seen = set()
    stack = [(0,b"",0,len(expected),False)]
    while stack:
        i,path,start,count,final = stack.pop()
        need(0 <= i < len(nodes) and i not in seen, "cyclic/foreign trie node")
        seen.add(i)
        k,j,n,lo,m = nodes[i]
        need((lo,m) == (start,count) and lo+m <= len(expected) and m > 0,
             "trie window disagrees with parent")
        need(i != 0 or (k == 42 and n > 0), "trie lacks root")
        need(all(s.startswith(path) for s in expected[lo:lo+m]), "trie misplaced child")
        need(not final or (k == 0 and n == 0 and m == 1 and expected[lo] == path),
             "trie erroneous exact terminator")
        if n == 0:
            need(j == 0 and m == 1, "ambiguous or loose leaf")
            continue
        need(not final and i < j and j+n <= len(nodes), "child span")
        edge = lo
        last = -1
        for idx in range(j,j+n):
            tag,_,_,p,t = nodes[idx]
            need(tag > last and p == edge and t > 0 and p+t <= lo+m,
                 "child windows do not partition")
            stack.append((idx,path if not tag else path+bytes((tag,)),p,t,not tag))
            edge += t
            last = tag
        need(edge == lo+m, "incomplete child partition")
    need(len(seen) == len(nodes), "unreferenced trie node")
    return nodes


def lookup(nodes, labels, term, *, exact):
    need(type(term) is bytes and len(term) <= 128 and b"\0" not in term,
         "query outside laboratory ASCII model")
    i = at = 0
    for _ in range(len(term)+2):
        _,begin,n,lo,count = nodes[i]
        if not n or (at == len(term) and not exact):
            return tuple(k for k in range(lo,lo+count)
                         if (labels[k]==term if exact else labels[k].startswith(term)))
        b = term[at] if at < len(term) else 0
        matches = tuple(k for k in range(begin,begin+n) if nodes[k][0] == b)
        if not matches:
            return ()
        need(len(matches)==1, "ambiguous child byte")
        i = matches[0]
        at += bool(b)
    raise ValueError("unbounded trie descent")


@dataclass(frozen=True)
class Search:
    edition_sha256: str
    revision_sha256: str
    source: Sources
    city_labels: tuple
    city_rows: tuple
    city_nodes: tuple
    street_groups: tuple
    logical: dict
    receipt: dict

    def find(self, city, street, *, exact=True):
        cities = lookup(self.city_nodes,self.city_labels,city,exact=True)
        if not cities:
            return ()
        (i,) = cities
        words, rd, nodes = self.street_groups[i]
        return tuple((rd[j],self.source.heads_by_rd[rd[j]]) for j in lookup(nodes,words,street,exact=exact))


def read_search(road, logical_rd, logical_cty, files, logical_typ=None):
    src = sources(road,logical_rd,logical_cty,logical_typ)
    need(set(files) == ROLES, "incomplete search resource quartet")
    logical, physical, bodies, counts = {}, {}, {}, {}
    for role,wire in sorted(files.items()):
        data,n_pages = unpack_physical(wire)
        logical[role] = data
        counts[role],bodies[role] = envelope(data,role,src.common)
        physical[role] = dict(sha256=sha(wire), logical_sha256=sha(data),
                              bytes=len(wire), logical_bytes=len(data), zip1_blocks=n_pages)
    ct,cl,rt,rl=(bodies[k] for k in ("CT","CL","RT","RL"))
    need(len(ct) == 14*counts["CT"] and len(cl) == 44*counts["CL"] and len(rl) == 61*counts["RL"],
         "search physical count vs logical body")
    need(counts["RL"] == len(src.names), "RL does not cover exact named RD domain")
    clrs = tuple(struct.iter_unpack("<I36sI",cl))
    rls = tuple(struct.iter_unpack("<I3s46s8s",rl))
    city_order = tuple(sorted(set(src.city_of_rd),key=src.cities.__getitem__))
    need(tuple(i for i,_,_ in clrs) == city_order, "CL owner lacks proved RD domain")
    city_labels = tuple(src.cities[i] for i in city_order)
    need(tuple(text_slot(x) for _,x,_ in clrs) == city_labels, "CL label disagrees with CTY")
    ct_nodes = trie_read(ct,city_labels)
    groups = []
    pos = lo = 0
    visited = set()
    r_count = p_count = 0
    for cid,_,ptr in clrs:
        need(ptr == pos and ptr+12 <= len(rt), "CL points to a different RT root")
        first,last,n = struct.unpack_from("<III",rt,pos)
        end = pos+12+n*14
        need(first == lo and first<=last<len(rls) and n>0 and end<=len(rt),
             "invalid RT/RL inclusive span")
        words, refs = [], []
        for i,pad,word,pad2 in rls[first:last+1]:
            label=text_slot(word)
            need(i < len(src.names) and i not in visited and not any(pad+pad2)
                 and src.city_of_rd[i] == cid and src.names[i] == label,
                 "RL points to different RD/CTY/S7 owner or label")
            words.append(label)
            refs.append(i)
            visited.add(i)
        need(sorted(set(words)) == words, "RL name order or duplicate")
        nodes = trie_read(rt[pos+12:end],tuple(words))
        for j,name in enumerate(words):
            need(lookup(nodes,words,name,exact=True)==(j,), "RT exact path disagrees with RL")
        prefixes = {word[:i] for word in words for i in range(1,len(word)+1)}
        for pre in prefixes:
            need(lookup(nodes,words,pre,exact=False)==tuple(
                j for j,k in enumerate(words) if k.startswith(pre)), "RT wrong overlapping prefix")
        r_count += len(words)
        p_count += len(prefixes)
        groups.append((tuple(words),tuple(refs),nodes))
        pos,lo=end,last+1
    need(pos == len(rt) and lo == len(rls) and visited == set(range(len(src.names))),
         "dangling RT/RL/RD tail")
    for i,s in enumerate(city_labels):
        need(lookup(ct_nodes,city_labels,s,exact=True)==(i,), "CT exact path disagrees with CL")
    skipped = sorted(set(range(len(src.cities))) - set(city_order))
    for i in skipped:
        need(not lookup(ct_nodes,city_labels,src.cities[i],exact=True), "unproved name admitted to CT")
    receipt = dict(schema="omega018-search-quartet-v1", status="BLOCKER 001 / NO_GO",
        edition_sha256=road["edition_sha256"],revision_sha256=road["revision_sha256"],
        input_sha256=src.inputs,files=physical,cty_total=len(src.cities),search_domains=len(clrs),
        cty_without_search_root=skipped,rt_exact_lookups=r_count,rt_prefix_lookups=p_count,
        physical_named_S7=sum(map(len,src.heads_by_rd)),rt_groups=len(groups),
        provider="independent host wire reader, not native OEM Open",iso_created=False,accepted_gates=[])
    return Search(road["edition_sha256"],road["revision_sha256"],src,city_labels,city_order,
                  ct_nodes,tuple(groups),logical,receipt)
