"""Fail-closed detached S8 Factory for the exact MF002 Kharkiv–Pisochyn revision.

Never creates a map, patches MP0, or authorizes navigation. Nonempty output
requires a private human-reviewed evidence manifest plus matching original
OSM address objects. Program checks the consistency, not the real-world truth,
of the reviewed side/approach/geometric evidence.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import struct
import sys
import unicodedata
from xml.etree import ElementTree as ET

BASE = Path(__file__).resolve().parents[1]
for part in ("h25_process", "map_factory_002"):
    sys.path.insert(0, str(BASE / part))

from h26_metric_readback import parse_mp0, strict_json
from numeric_author import Mode, Span, encode

PINS = {
    "mp0": "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f",
    "rd": "21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108",
    "crosswalk": "463a8f2d7713c3dcc02d99b97ab08c22c78786b79e3f979029498ded5556cee7",
    "source": "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741",
    "manifest": "da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad",
}
SCHEMA = "mf003-s8-review-evidence-v1"
OUT_SCHEMA = "mf003-s8-detached-non-drivable-v1"
LIMIT = 65535
OFF = Span(Mode.DISABLED, 0, 0)
HEX = re.compile("[0-9a-f]{64}")
DECIMAL = re.compile("[1-9][0-9]{0,5}")
ROW = struct.Struct("<HBI")


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def digest(blob):
    return sha256(blob).hexdigest()


def read_pinned(path, kind):
    data = Path(path).read_bytes()
    require(digest(data) == PINS[kind], f"wrong {kind} revision")
    return data


def obj_fields(obj, keys):
    require(type(obj) is dict and obj.keys() == set(keys.split()), "unexpected evidence schema")


def uint(v, limit, *, small=0):
    require(type(v) is int and small <= v <= limit, "not an allowed exact integer")
    return v


def evidence_hash(s):
    require(type(s) is str and HEX.fullmatch(s) and s != "0"*64,
            "missing or invalid private evidence digest")
    return s


def literal(s):
    return " ".join(unicodedata.normalize("NFC", s).casefold().split())


@dataclass(frozen=True)
class PhysicalBinding:
    parcel: int
    edge: int
    rd: int
    city: int
    source: tuple[int,int,int,int] # exact OSM way, ordinal, directed source endpoint pair
    copies: int
    s5_length: int
    s7: bytes


@dataclass(frozen=True)
class Graph:
    named: dict[tuple[int,int],PhysicalBinding]
    raw_page_size: tuple[int,...]
    # Certificate counts from read-only physical identity verification, not rebuilt lengths.
    counts: dict

    @classmethod
    def load(cls, tx, source):
        tx = Path(tx)
        manifest = strict_json(read_pinned(tx/"H26-MAP-FACTORY-002-MANIFEST.json","manifest"))
        mp0 = read_pinned(tx/manifest["resources"]["MP0"]["file"],"mp0")
        rd = read_pinned(tx/manifest["resources"]["RD"]["file"],"rd")
        cross = strict_json(read_pinned(tx/"private"/"FINAL-CROSSWALK.private.json","crosswalk"))
        with Path(source).open("rb") as f:
            require(file_digest(f,"sha256").hexdigest() == PINS["source"], "wrong source revision")
        require(manifest["native_accepted"] is False and manifest["release"] == "NO_GO"
                and manifest["installable"] is False and manifest["drivable"] is False,
                "baseline is not the immutable disabled transaction")
        c = cross["summary"]
        require(c["mp0_sha256"] == PINS["mp0"] and c["source_sha256"] == PINS["source"]
                and c["release"] == "NO_GO" and c["address_inference"] is False,
                "stale source/graph binding")
        count = struct.unpack_from("<I",rd,86)[0]
        end = struct.unpack_from("<I",rd,90)[0]
        require(count == 2976 and len(rd) == end == 94 + 60*count, "bad RD framing")
        cities = [struct.unpack_from("<I",rd,94+i*60)[0] for i in range(count)]
        require(set(cities) == {0,1}, "unexpected RD domain")
        g = parse_mp0(mp0,count)
        prefixes = []
        for page in g.parcels:
            off, num, end = struct.unpack_from("<HHH",page.raw,28)
            require(end-off==ROW.size*num and num==len(page.names), "S7 wire extent")
            prefixes.append({struct.unpack_from("<H",page.raw,i)[0]:page.raw[i:i+ROW.size]
                             for i in range(off,end,ROW.size)})
        named = {}
        seen = set()
        split_total=split_named=logical_named=short_named=0
        for record in cross["records"]:
            w,o,a,b,forward,head0,head1,physical = record
            require(type(forward) is bool and forward==(a<b) and a!=b, "stale source orientation")
            require(len(physical) in (1,2), "unproved copy cardinality")
            split_total += len(physical)==2
            rows = []
            for p,e,first,last in physical:
                require(0<=p<len(g.parcels) and 0<=e<len(g.parcels[p].edges) and (p,e) not in seen,
                        "absent or duplicate physical S5")
                seen.add((p,e))
                page=g.parcels[p]
                edge=page.edges[e]
                require(edge.ends==(tuple(first),tuple(last)), "wrong directed physical endpoints")
                for (external,slot),(home,head) in zip(edge.ends,(head0,head1),strict=True):
                    require(external==(p!=home) and ((page.foreign[slot]==g.parcels[home].positions[head])
                            if external else slot==head), "wrong ordered S5 head identity")
                r=page.names.get(e)
                if r is not None:
                    prefix=prefixes[p][e]
                    require(ROW.unpack(prefix)==(e,0,r), "changed same-key S7 association")
                    row=PhysicalBinding(p,e,r,cities[r],(w,o,a,b),len(physical),edge.length,prefix)
                    rows.append(row)
                    named[p,e]=row
                    short_named += edge.length < 4
            require(not rows or len(rows)==len(physical) and len({(x.rd,x.city) for x in rows})==1,
                    "physical copies disagree on RD/city")
            logical_named += bool(rows)
            split_named += bool(rows) and len(physical)==2
        sizes=tuple(len(p.raw) for p in g.parcels)
        require(len(sizes)==82 and len(seen)==116090 and len(cross["records"])==114653
                and split_total==1437 and split_named==830 and logical_named==43374
                and len(named)==sum(len(p.names) for p in g.parcels)==44204,
                "unexpected frozen graph address cardinalities")
        return cls(named,sizes,{"physical_s5":len(seen),"physical_s7":len(named),"logical_named":logical_named,
                                "reciprocal_named_pairs":split_named,"short_named_s5":short_named,"parcels":len(sizes),
                                "s8_in_frozen_base":0,"s9_in_frozen_base":0})


def f32(v):
    return struct.unpack("<f",struct.pack("<f",v))[0]


def position_words(number, start, end, length):
    """Predict the tested isolated branch, not routing acceptance."""
    require(min(start,end)<=number<=max(start,end), "number outside oriented interval")
    if end==start:
        cls=4  # A singleton is explicitly NOT an arbitrary position code.
    else:
        ratio=f32(f32(number-start)/f32(end-start))
        cls=1+int(f32(ratio*6.0)+0.5)
    return cls, int(f32(f32((cls-1)/6.0)*f32(length)))


def source_facts(source, wanted):
    """Load just requested OSM objects/ways; never exports locations or source IDs."""
    if not wanted:
        return {}
    found = {}
    with Path(source).open("rb") as stream:
        require(file_digest(stream,"sha256").hexdigest()==PINS["source"], "wrong canonical XML revision")
        stream.seek(0)
        it = ET.iterparse(stream, ("start","end"))
        _,root=next(it)
        require(root.tag=="osm", "not canonical OSM XML")
        depth=1
        for event,e in it:
            if event=="start":
                depth+=1
                continue
            if depth==2:
                require(e.tag!="remark","incomplete source")
                if e.tag in ("node","way","relation"):
                    pair=e.tag,int(e.attrib["id"])
                    if pair in wanted:
                        pairs=[(t.attrib["k"],t.attrib["v"]) for t in e.findall("tag")]
                        tags=dict(pairs)
                        require(len(tags)==len(pairs) and pair not in found, "duplicate source fields")
                        refs=tuple(int(n.attrib["ref"]) for n in e.findall("nd"))
                        found[pair]=int(e.attrib["version"]),tags,refs
                root.remove(e)
            depth-=1
    require(found.keys()==wanted, "reviewed object not in canonical XML")
    return found


def compile_checked(graph, intent, *, read_facts):
    """Build a private non-installable detached row plan, always fail closed.

    read_facts is a host test seam. CLI only uses the pinned OSM reader above.
    It is never injected into a stock routine or used to synthesize its result.
    """
    obj_fields(intent,"schema pins records")
    require(intent["schema"]==SCHEMA and intent["pins"]==PINS, "mixed evidence revision")
    require(type(intent["records"]) is list and len(intent["records"])<=len(graph.named),
            "invalid evidence cardinality")
    queries=set()
    entries=[]
    seen=set()
    wanted=set()
    number_objects=set()
    headroom=Counter()
    for rec in intent["records"]:
        obj_fields(rec,"s5 city rd source_way_occurrence stored_s5_direction logical_slot parity start end reviewed_side_sha256 houses")
        phys=rec["s5"]
        require(type(phys) is list and len(phys)==2, "expected typed parcel and S5 ordinal")
        p=uint(phys[0],len(graph.raw_page_size)-1)
        e=uint(phys[1],4095)
        require((p,e) in graph.named and (p,e) not in seen,
                "missing same-key S7 or duplicate numeric key")
        seen.add((p,e))
        bound=graph.named[p,e]
        require(bound.copies==1, "reciprocal address representation is not proven")
        require(bound.s5_length>=4, "short S5 allows local reading only")
        require(uint(rec["rd"],0xffffffff)==bound.rd and uint(rec["city"],1)==bound.city,
                "wrong city or RD for physical S7")
        src=rec["source_way_occurrence"]
        require(type(src) is list and len(src)==4 and all(type(v) is int for v in src)
                and tuple(src)==bound.source, "wrong directed OSM occurrence")
        stored=rec["stored_s5_direction"]
        require(type(stored) is list and len(stored)==2 and all(type(v) is int for v in stored)
                and tuple(stored)==tuple(sorted(bound.source[2:])),
                "position evidence must follow the stored S5 orientation")
        side=uint(rec["logical_slot"],1)
        mode=Mode(uint(rec["parity"],2))
        start=uint(rec["start"],262144,small=1)
        end=uint(rec["end"],262144,small=1)
        evidence_hash(rec["reviewed_side_sha256"])
        active=Span(mode,start,end)
        payload=encode(active, OFF, section=8) if side==0 else encode(OFF,active,section=8)
        require(type(rec["houses"]) is list, "every emitted number needs individual evidence")
        step=1 if mode==Mode.ANY else 2
        expected=list(range(start,end+(1 if end>=start else -1),step*(1 if end>=start else -1)))
        require(len(rec["houses"])==len(expected), "no invented range/intermediate numbers")
        wanted.add(("way",bound.source[0]))
        sources=[]
        for claim,expected_number in zip(rec["houses"],expected,strict=True):
            obj_fields(claim,"number entity version projected_offset_word address_review_sha256 approach_review_sha256")
            n=uint(claim["number"],262144,small=1)
            require(n==expected_number and (bound.city,bound.rd,n) not in queries,
                    "unproven range order or exact query competition")
            queries.add((bound.city,bound.rd,n))
            identity=claim["entity"]
            require(type(identity) is list and len(identity)==2 and identity[0] in ("node","way","relation"),
                    "invalid house source type")
            who=identity[0],uint(identity[1],(1<<63)-1,small=1)
            require(who not in number_objects, "same address object used twice")
            number_objects.add(who)
            wanted.add(who)
            cred=(evidence_hash(claim["address_review_sha256"]),evidence_hash(claim["approach_review_sha256"]))
            require(cred[0]!=cred[1], "address and approach reviews must be distinct")
            cls,got=position_words(n,start,end,bound.s5_length)
            explicit=uint(claim["projected_offset_word"],bound.s5_length)
            require(explicit==got,
                    "native quantized position disagrees with independently reviewed offset")
            sources.append((who,uint(claim["version"],(1<<31)-1,small=1),n,cls,got))
        headroom[p]+=11
        require(graph.raw_page_size[p]+headroom[p]<=LIMIT, "detached rows exceed logical parcel envelope")
        wire=bound.s7+payload.data
        require(len(wire)==11 and ROW.unpack_from(wire)==(e,0,bound.rd), "carrier changed")
        entries.append((bound,sources,wire))

    facts=read_facts(wanted)
    require(facts.keys()==wanted, "incomplete independent source facts")
    local_rows=[]
    for bound,address_rows,wire in sorted(entries,key=lambda r:(r[0].parcel,r[0].edge)):
        w,o,a,b=bound.source
        _,road,refs=facts["way",w]
        require(refs[o:o+2]==(a,b) and road.get("highway") and literal(road.get("name","")),
                "wrong OSM way node order or missing literal name")
        for key,version,number,_,_ in address_rows:
            actual,tag,_=facts[key]
            real=tag.get("addr:housenumber","")
            require(actual==version and DECIMAL.fullmatch(real) and int(real)==number,
                    "exact canonical address missing, suffixed, or stale")
            require(literal(road["name"])==literal(tag.get("addr:street","")),
                    "literal address street differs from source way")
        local_rows.append({"parcel":bound.parcel,"s5_ordinal":bound.edge,"rd_ordinal":bound.rd,
                           "row_hex":wire.hex(),"aligned_native_position_queries":len(address_rows)})
    return {"schema":OUT_SCHEMA, "release":"NO_GO","base_pins":PINS,"counts":graph.counts,
            "installable":False,"native_accepted":False,"native_geometry_checked_by_live_provider":False,
            "retains_original_s7":True, "s8_rows_detached":len(local_rows),
            "requires_private_evidence_at_release":True, "exact_queries_in_plan":len(queries),
            "rows":local_rows}


def dump(v):
    return (json.dumps(v,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode("ascii")


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("transaction",type=Path)
    ap.add_argument("source",type=Path)
    ap.add_argument("--evidence",type=Path)
    ap.add_argument("--evidence-sha256")
    ap.add_argument("--private-plan",type=Path)
    a=ap.parse_args()
    require(bool(a.evidence)==bool(a.evidence_sha256)==bool(a.private_plan),
            "reviewed evidence requires its trusted pin and a new private output path")
    graph=Graph.load(a.transaction,a.source)
    intent={"schema":SCHEMA,"pins":PINS,"records":[]}
    evidence_digest=None
    if a.evidence:
        data=a.evidence.read_bytes()
        evidence_digest=digest(data)
        require(evidence_digest==evidence_hash(a.evidence_sha256),"wrong private review envelope")
        intent=strict_json(data)
    plan=compile_checked(graph,intent,read_facts=lambda wanted:source_facts(a.source,wanted))
    if a.private_plan:
        fd=os.open(a.private_plan,os.O_WRONLY | os.O_CREAT | os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as out:
            out.write(dump(plan))
    public={k:v for k,v in plan.items() if k!="rows"}
    public["reviewed_evidence_present"]=evidence_digest is not None
    public["missing_evidence"]=[] if evidence_digest else [
        "independently reviewed exact canonical number and resolved legal approach",
        "logical slot on that directed physical key, and measured longitudinal offset",
    ]
    print(dump(public).decode("ascii"),end="")


if __name__=="__main__":
    main()
