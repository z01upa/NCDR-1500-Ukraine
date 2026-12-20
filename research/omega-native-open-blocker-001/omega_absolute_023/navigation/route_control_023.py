"""Source-only diagnostics for a proposed OSM sequence. No Siemens routing, permissions or cost."""
from __future__ import annotations
import argparse
import json
import sqlite3
from functools import lru_cache
from pathlib import Path

UNIT = 1_000_000
DIRECTIONS = ("left_turn", "right_turn", "straight_on", "u_turn")
KNOWN = {p + v for p in ("only_", "no_") for v in DIRECTIONS}
SCOPE = "Local explicit motorcar turn rules, adjacent source node IDs and explicit oneway only"


def inspect_sequence(db: sqlite3.Connection, legs: list[dict]) -> dict:
    """a,b follow travel (not way storage). start,end are millionths in a->b orientation.
    Source relation candidates are located via any member node/way touched. An absent
    relation cannot be inferred; no result in this API ever grants a travel permission.
    """
    reasons = []
    def note(level, reason, **evidence):
        reasons.append(dict(level=level, reason=reason, **evidence))

    @lru_cache(maxsize=512)
    def tags(kind, i):
        row = db.execute("SELECT tags FROM objects WHERE kind=? AND id=?", (kind, i)).fetchone()
        return json.loads(row[0]) if row else None

    @lru_cache(maxsize=512)
    def refs(kind, i):
        return tuple(db.execute("SELECT target_kind,target_id,role FROM refs WHERE owner_kind=? "
                                "AND owner_id=? ORDER BY ordinal", (kind, i)))

    def way_nodes(i):
        return tuple(r[1] for r in refs("way", i) if r[0] == "node")

    def closure(why, i):
        note("HELD", why, leg=i)

    if not isinstance(legs, list) or not legs:
        raise ValueError("nonempty array of legs required")
    ways, touched, transitions = set(), set(), []
    for i, leg in enumerate(legs):
        if not isinstance(leg,dict) or set(leg) != {"a","b","way","start","end"} or any(type(v) != int for v in leg.values()):
            raise ValueError("each leg requires integer a,b,way,start,end")
        a,b,w,s,e = (leg[k] for k in ("a","b","way","start","end"))
        if not (w>0 and a>0 and b>0 and a != b and 0<=s<e<=UNIT):
            raise ValueError("invalid directed leg/positive OSM ID or partial interval")
        ways.add(w); touched.update((a,b))
        if i:
            p = legs[i-1]
            if p["end"] != UNIT or s != 0 or p["b"] != a:
                closure("DISCONNECTED_OR_INTERIOR_SPLICE",i)
            else:
                transitions.append((i,a,p["way"],w,p["a"],b))
        wt = tags("way",w)
        if wt is None or tags("node",a) is None or tags("node",b) is None:
            closure("MISSING_WAY_OR_ENDPOINT",i); continue
        ns = way_nodes(w)
        forward = sum(x==a and y==b for x,y in zip(ns,ns[1:]))
        reverse = sum(x==b and y==a for x,y in zip(ns,ns[1:]))
        if forward + reverse != 1:
            closure("NONADJACENT_OR_AMBIGUOUS_WAY_OCCURRENCE",i); continue
        ow = wt.get("oneway")
        if any(k.startswith("oneway:") for k in wt):
            closure("QUALIFIED_ONEWAY_UNRESOLVED",i)
        elif ow in {"yes","1","true","-1"}:
            if (ow == "-1") == bool(forward):
                note("BLOCKED","EXPLICIT_ONEWAY_OPPOSES_TRAVEL",leg=i,way=w)
        elif ow not in {None,"no","0","false"} or (ow is None and (wt.get("junction") in {"roundabout","circular"} or wt.get("highway") == "motorway")):
            closure("UNRESOLVED_ONEWAY",i)
        # Access and physical qualification belong to the semantic compiler. Do not guess.
        for k in wt:
            if k.split(":")[0] in {"access","vehicle","motor_vehicle","motorcar","maxwidth","maxheight","maxweight","maxaxleload","maxlength","barrier"} and not (k in {"access","vehicle","motor_vehicle","motorcar"} and wt[k]=="yes"):
                closure("ACCESS_OR_VEHICLE_QUALIFICATION_NOT_EVALUATED",i); break
        for n in (a,b):
            t = tags("node",n)
            if t and any(k=="barrier" or k.split(":")[0] in {"access","motor_vehicle","vehicle","motorcar","maxheight","maxwidth"} for k in t):
                note("HELD","NODE_ACCESS_OR_BARRIER_NOT_EVALUATED",leg=i,node=n)

    candidates = set()
    for kind,ids in (("node",touched),("way",ways)):
        for n in ids:
            candidates.update(r[0] for r in db.execute(
                "SELECT owner_id FROM refs WHERE owner_kind='relation' AND target_kind=? AND target_id=?", (kind,n)))
    evaluated = []
    contributions = {}
    for rid in sorted(candidates):
        rt = tags("relation",rid)
        if rt is None:
            note("HELD","MISSING_REFERENCING_RELATION",relation=rid); continue
        if not (rt.get("type","").startswith("restriction") or any(k=="restriction" or k.startswith("restriction:") for k in rt)):
            continue
        members = refs("relation",rid)
        roles = {role:[(k,obj) for k,obj,v in members if v==role] for role in ("from","via","to")}
        def held(reason):
            note("HELD",reason,relation=rid,ordered_members=[list(x) for x in members])
        if len(members)!=3 or any(len(seq)!=1 for seq in roles.values()) or tuple(
                roles[x][0][0] for x in ("from","via","to")) != ("way","node","way"):
            held("ORDERED_VIA_WAY_OR_UNSUPPORTED_MEMBERSHIP"); continue
        f,via,to = (roles[x][0][1] for x in ("from","via","to"))
        relevant = [v for v in transitions if (v[1],v[2]) == (via,f)]
        if not relevant: continue
        benign={"type","restriction","name","note","source","ref","description","created_by"}
        if rt.get("type")!="restriction" or rt.get("restriction") not in KNOWN or any(k not in benign for k in rt):
            held("UNSUPPORTED_CONDITIONAL_MODE_EXCEPTION_OR_VALUE"); continue
        # A supported role must establish which side of its way is used. Same-way
        # U-turns and interior junctions have multiple arms; do not guess them.
        if f == to or any(tags(k,n) is None for k,n,_ in members) or any(
                len(ns)<2 or ns.count(via)!=1 or via not in (ns[0],ns[-1]) for ns in [way_nodes(f),way_nodes(to)]):
            held("MISSING_OR_AMBIGUOUS_RESTRICTION_ARM"); continue
        for i,_,_,exit_way,_,_ in relevant:
            rule = rt["restriction"]
            forbidden = (rule.startswith("no_") and exit_way==to) or (rule.startswith("only_") and exit_way!=to)
            evaluated.append({"at_leg":i,"relation":rid,"rule":rule,"blocks":forbidden})
            contributions.setdefault(i,[]).append((rid,rule,to,forbidden))
    for i,votes in contributions.items():
        mandatory={v[2] for v in votes if v[1].startswith("only_")}
        prohibited={v[2] for v in votes if v[1].startswith("no_")}
        if len(mandatory)>1 or mandatory & prohibited:
            note("HELD","CONFLICTING_NODE_TURN_RELATIONS",leg=i,relations=sorted(v[0] for v in votes))
        else:
            for rid,_,_,forbidden in votes:
                if forbidden: note("BLOCKED","PROHIBITED_OR_NONMANDATORY_EXIT",leg=i,relation=rid)
    pin=None
    if db.execute("SELECT 1 FROM sqlite_master WHERE type=\'table\' AND name=\'manifest\'").fetchone():
        entry=db.execute("SELECT value FROM manifest WHERE key=\'receipt\'").fetchone()
        if entry:
            meta=json.loads(entry[0]); pin={k:meta[k] for k in ("source_sha256","index_sha256")}

    levels = {r["level"] for r in reasons}
    return {"schema":"omega023/source-sequence-v1","scope":SCOPE,"status":
            "BLOCKED" if "BLOCKED" in levels else "HELD" if "HELD" in levels else "NO_BLOCKER_IN_SCOPE",
            "source_index_receipt":pin,"implicit_rules_or_coverage_certified":False,
            "reasons":reasons,"evaluated_node_turns":evaluated,"legs":len(legs),
            "grants_road_permission":False,"native_route":False,"diagnostic_overlay_eligible":
            False,"release":"BLOCKER 001 / NO_GO"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("index",type=Path); p.add_argument("sequence",type=Path)
    a=p.parse_args()
    uri = a.index.resolve().as_uri()+"?mode=ro"
    with sqlite3.connect(uri,uri=True) as db:
        res=inspect_sequence(db,json.loads(a.sequence.read_text(encoding="utf-8")))
    print(json.dumps(res,sort_keys=True,ensure_ascii=False))
if __name__=="__main__":
    main()
