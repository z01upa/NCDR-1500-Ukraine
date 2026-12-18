"""H22 author-only dual CT/CL/RT/RL/RD. Requires source-to-physical provenance."""
import argparse
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import re
from struct import pack
import unicodedata
import xml.etree.ElementTree as ET

from shapely.geometry import LineString, shape
from shapely.prepared import prep
from author_search import LEGACY_PREFIX, compile_shards, cty_labels, load_h6, verify_shards
from graph_scope import READER_PIN, catalogue, load_archive, parcel

SOURCE = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
ALTERNATE = "98a4281cff8fd9785910b580792c10fb77d3a5eb4cf50a6b46815d2450bd61d3"
GRAPH = "87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"
CTY = "4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3"
BOUNDARY = (
    "10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8",
    "3b30b87c9a9cf9907bd459d6ca1033a5e4f64c8065cfcdec8ddbec533d09023e",
)
# Author ASCII keys only; neither native input order nor official geographic names.
# Context-dependent national transliteration is intentionally not inferred.
UK = dict(zip("АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ",
              ("A","B","V","H","G","D","E","IE","ZH","Z","Y","I","I","I","K",
               "L","M","N","O","P","R","S","T","U","F","KH","TS","CH","SH","SHCH","","IU","IA"),
              strict=True))
PUNCT = str.maketrans({"’":"'", "ʼ":"'", "`":"'", "–":"-", "—":"-", "‑":"-"})
TYPE_TOKENS = {"ВУЛИЦЯ","ВУЛ."}
ASCII_KEY = re.compile(r"^[A-Z0-9][A-Z0-9 '\-]*$")

def need(ok, why):
    if not ok:
        raise ValueError(why)

def digest(b):
    return sha256(b).hexdigest()

def canon(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",",":")).encode()

def unique(pairs):
    v = dict(pairs)
    need(len(v) == len(pairs), "duplicate JSON property")
    return v

def name_policy(raw):
    original = " ".join(unicodedata.normalize("NFC", raw).upper().translate(PUNCT).split())
    fields = original.split()
    if len(fields)>1 and fields[0] in TYPE_TOKENS:
        fields = fields[1:]
    if len(fields)>1 and fields[-1] in TYPE_TOKENS:
        fields = fields[:-1]
    literal = " ".join(fields)
    accepted = " ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'-"
    if any(x not in UK and x not in accepted for x in literal):
        return None
    ascii_key = "".join(UK.get(x,x) for x in literal)
    if not 1 <= len(ascii_key) <= 36 or not ASCII_KEY.fullmatch(ascii_key):
        return None
    return literal, ascii_key.encode("ascii")

def read_polygons(data, *, actual_required=True):
    polys = []
    if actual_required:
        need(tuple(map(digest,data)) == BOUNDARY, "wrong independently reviewed settlement polygons")
    for b in data:
        v=json.loads(b,object_pairs_hook=unique)
        need(v["type"]=="FeatureCollection" and len(v["features"])==1, "expected one settlement feature")
        g=shape(v["features"][0]["geometry"])
        need(g.geom_type in ("Polygon","MultiPolygon") and g.is_valid and g.area > 0, "invalid settlement polygon")
        polys.append(g)
    need(len(polys)==2 and polys[0].intersection(polys[1]).area < 1e-12, "settlement interiors overlap")
    return tuple(map(prep, polys))

def city_owner(polygons, coords):
    if len(coords) != 2 or coords[0] == coords[1]:
        return None
    line = LineString(coords)
    owners=[i for i,g in enumerate(polygons) if g.covers(line)]
    return owners[0] if len(owners)==1 else None

def parse_source(source, ledger):
    want_way={r[0] for r in ledger}
    want_node={n for r in ledger for n in r[2:4]}
    ways,nodes={},{}
    events=iter(ET.iterparse(BytesIO(source),events=("start","end")))
    _,root=next(events)
    need(root.tag=="osm", "expected pinned OSM source")
    for ev,e in events:
        if ev!="end" or e.tag not in ("node","way","relation"):
            continue
        key=int(e.get("id"))
        if e.tag=="node" and key in want_node:
            need(key not in nodes,"duplicate source node")
            dec=tuple(Decimal(e.get(k)) for k in ("lon","lat"))
            need(all(x.is_finite() for x in dec) and -180<=dec[0]<=180 and -90<=dec[1]<=90,"invalid coordinates")
            nodes[key]=(tuple(map(float,dec)),tuple(round(x*100000) for x in dec))
        elif e.tag=="way" and key in want_way:
            need(key not in ways,"duplicate source way")
            tags=[t.get("v") for t in e.findall("tag") if t.get("k")=="name"]
            v=int(e.get("version"))
            need(v>0 and len(tags)<2,"missing version or conflicting source names")
            ways[key] = (v,tags[0] if tags else None,tuple(int(n.get("ref")) for n in e.findall("nd")))
        root.remove(e)
    need(set(nodes)==want_node and set(ways)==want_way,"source identity absent")
    return nodes,ways

def exact_edges(ledger, nodes, ways, decoded):
    """Authenticate every source occurrence/physical copy before using any RD geometry."""
    xy_to_head=defaultdict(list)
    for p,d in enumerate(decoded):
        for s in d["nodes"]:
            xy_to_head[tuple(d["coordinates"][s])].append((p,s))
    seen_id,seen_copy=set(),set()
    node_head={};head_node={}
    for way,ordinal,a,b,forward,ha,hb,copies in ledger:
        need(type(ordinal) is int and ordinal>=0 and type(forward) is bool and a!=b and forward==(a<b),
             "bad occurrence or mismatched source/writer orientation")
        version,name,refs=ways[way]
        need((way,ordinal) not in seen_id and refs[ordinal:ordinal+2]==(a,b),"source occurrence drift")
        seen_id.add((way,ordinal))
        hw=tuple(map(tuple,(ha,hb)))
        oriented=(a,b) if forward else (b,a)
        for no,(p,s) in zip(oriented,hw,strict=True):
            need(0<=p<len(decoded) and s in decoded[p]["nodes"] and
                 tuple(decoded[p]["coordinates"][s])==nodes[no][1],
                 "physical head does not match source node")
            need(node_head.setdefault(no,(p,s))==(p,s) and head_node.setdefault((p,s),no)==no,
                 "head/source identity not bijective")
        owners={p for p,s in hw}
        need(len(copies)==len(owners) and {c[0] for c in copies}==owners, "missing reciprocal S5")
        physical=[]
        for p,s,w0,w1 in copies:
            need(0<=s<len(decoded[p]["edges"]) and (p,s) not in seen_copy,
                 "physical copy reused or out of range")
            e=decoded[p]["edges"][s]
            need(tuple(map(tuple,(w0,w1)))==tuple(map(tuple,e["ends"])),"physical endpoint record differs")
            out=[]
            for foreign,j in e["ends"]:
                if foreign:
                    poss=xy_to_head[tuple(decoded[p]["secondary"][j])]
                    need(len(poss)==1 and poss[0][0]!=p,"foreign head ambiguous")
                    out.append(poss[0])
                else:
                    need(j in decoded[p]["nodes"],"physical continuation is not head")
                    out.append((p,j))
            need(tuple(out)==hw,"S5 resolves to other physical heads")
            physical.append((p,s))
            seen_copy.add((p,s))
        yield (way,version,ordinal,a,b,name,tuple(sorted(physical)))
    need(len(seen_copy)==sum(len(x["edges"]) for x in decoded),"graph copies not completely covered")

def compile_bound(cty, polygons, nodes, edges):
    labels=cty_labels(cty)
    need(labels=={0:b"KHARKIV",1:b"PISOCHYN"},"wrong H22 city namespace")
    keys=defaultdict(list)
    spellings=defaultdict(set)
    counts=Counter()
    for way,version,ordinal,a,b,label,phys in edges:
        counts["source_graph_occurrences"]+=1
        if not label:
            counts["no_source_name"]+=1
            continue
        city=city_owner(polygons,(nodes[a][0],nodes[b][0]))
        if city is None:
            counts["not_wholly_within_one_settlement"]+=1
            continue
        policy=name_policy(label)
        if policy is None:
            counts["outside_ascii_author_policy"]+=1
            continue
        lit,key=policy
        if nodes[a][1]==nodes[b][1]:
            counts["rounded_point_not_a_road_extent"]+=1
            continue
        group=(city,key)
        spellings[group].add(lit)
        keys[group].append((way,version,ordinal,a,b,city,phys))
    rows=[]
    local=[]
    per_city=Counter()
    for (city,key),claims in sorted(keys.items()):
        if len(spellings[city,key])!=1:
            counts["ambiguous_search_keys"]+=1
            counts["occurrences_with_ambiguous_keys"]+=len(claims)
            continue
        rd_i=len(rows)
        pts={nodes[n][1] for _,_,_,a,b,*_ in claims for n in (a,b)}
        x0=min(x for x,_ in pts); x1=max(x for x,_ in pts)
        y0=min(y for _,y in pts); y1=max(y for _,y in pts)
        need(x0!=x1 or y0!=y1,"empty graph extent")
        rows.append(pack("<IIiiii36s",city,0,x0,y0,x1-x0,y1-y0,key))
        local.extend([w,ver,o,a,b,c,rd_i,physical] for w,ver,o,a,b,c,physical in claims)
        per_city[city]+=1
        counts["rd_bound_source_occurrences"]+=len(claims)
        counts["rd_bound_physical_s5"]+=sum(len(z[-1]) for z in claims)
    need(set(per_city)==set(labels),"one city has no graph-bound names")
    counts["rd_rows"]=len(rows)
    rd=LEGACY_PREFIX+pack("<HII",4,len(rows),94+60*len(rows))+b"".join(rows)
    shards,_,pending=compile_shards(cty,rd)
    need(not pending,"H21 compiler left unresolved city groups")
    readback=verify_shards(shards,cty,rd)
    return {**shards,"RD":rd}, sorted(local), dict(sorted(counts.items())), readback

def read_mod(path):
    need(digest(path.read_bytes())==READER_PIN,"independent MP0 reader revision changed")
    spec=importlib.util.spec_from_file_location("h22_search_reader",path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.read

def build(a):
    source=a.source.read_bytes()
    source_scope=("reviewed_envelope_765_ways" if a.alternate_reviewed_source else "canonical_national_769_ways")
    expected_source=(ALTERNATE if a.alternate_reviewed_source else SOURCE)
    need(digest(source)==expected_source,"input is not the selected pinned dual union")
    graph,_=load_archive(a.h6_archive,"kharkiv-pisochyn")
    cty=load_h6(a.h6_archive,"greater")["CTY"]
    need(digest(graph)==GRAPH and digest(cty)==CTY,"wrong dual graph or city table")
    ledger=a.ledger.read_bytes()
    need(digest(ledger)==a.ledger_sha256,"ledger not independently pinned")
    obj=json.loads(ledger,object_pairs_hook=unique)
    summary,rows=obj["summary"],obj["records"]
    need(summary["schema"]=="mp0-physical-crosswalk-v1" and summary["source_sha256"]==expected_source and
         summary["mp0_sha256"]==GRAPH and summary["logical_edges"]==len(rows) and
         summary["records_sha256"]==digest(canon(rows)) and summary["release"]=="NO_GO"
         and summary["address_inference"] is False,"ledger mismatched or unsupported")
    p=read_polygons((a.kharkiv_boundary.read_bytes(),a.pisochyn_boundary.read_bytes()))
    nodes,ways=parse_source(source,rows)
    read=read_mod(a.reader)
    decoded=tuple(parcel(graph,r,read) for r in catalogue(graph))
    out,local,counts,readback=compile_bound(cty,p,nodes,exact_edges(rows,nodes,ways,decoded))
    pins={"source_sha256":expected_source,"source_revision":source_scope,"mp0_sha256":GRAPH,"cty_sha256":CTY,"boundaries":BOUNDARY,
          "ledger_sha256":a.ledger_sha256,"rd_sha256":digest(out["RD"])}
    rec={"schema":"h22-dual-rd-bindings-v1","pins":pins,"records":local,
         "records_sha256":digest(canon(local)),"scope":"LAB_EDGE_OCCURRENCE_NAMES_NOT_HOUSE_NUMBERS","release":"NO_GO"}
    key_rows=[i for i,o in enumerate(range(94,len(out["RD"]),60)) if out["RD"][o+24:o+60].rstrip(b"\0")==b"KOSMICHNA"]
    matched=[dict(rd_ordinal=r[6],occurrence_sha256=digest(canon(r[:5])),physical_s5=r[7]) for r in local
             if r[6] in key_rows and r[5]==0 and (19,24) in r[7]]
    proof={"pins":pins,"counts":counts,"readback":readback,"bindings_sha256":digest(canon(rec)),
           "kosmichna_control_matches":matched,"logical_sha256":{k:digest(v) for k,v in sorted(out.items())},
           "scope":"LAB_SOURCE_DUAL_RD_AND_SEARCH_ONLY","native_accepted":False,"release":"NO_GO"}
    return out,rec,proof

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("source","h6_archive","ledger","kharkiv_boundary","pisochyn_boundary","reader","out"):
        p.add_argument(k,type=Path)
    p.add_argument("--ledger-sha256",required=True)
    p.add_argument("--alternate-reviewed-source",action="store_true",
                   help="explicitly select the smaller independently reviewed source; never substitutes for canonical 769 ways")
    p.add_argument("--local-bindings",action="store_true",help="write graph/source bindings locally; never publish")
    a=p.parse_args()
    out,rec,proof=build(a)
    a.out.mkdir(exist_ok=False)
    for k,v in sorted(out.items()):
        with (a.out/f"DUAL.NON_DRIVABLE.{k.lower()}logical").open("xb") as f:
            f.write(v)
    if a.local_bindings:
        with (a.out/"PRIVATE-RD-BINDINGS.json").open("xb") as f:
            f.write(canon(rec)+b"\n")
    s=json.dumps(proof,indent=2,sort_keys=True)+"\n"
    (a.out/"DUAL-SEARCH-EVIDENCE.json").write_text(s)
    print(s,end="")

if __name__=="__main__":
    main()
