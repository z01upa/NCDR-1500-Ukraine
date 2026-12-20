"""Private source queries on 20 role-reordered H26 candidates; only aggregate output.
No route search, tiles, coordinates, IDs, address, driving permission or OEM data are emitted.
"""
import argparse
from collections import Counter
import json
import sqlite3
from pathlib import Path
from route_control_023 import inspect_sequence
H26="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
POINT={p+d for p in ("only_","no_") for d in ("left_turn","right_turn","straight_on")}

def open_index(path):
    from contextlib import closing
    return closing(sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True))

def manifest(db):
    return json.loads(db.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])

def members(db,kind,i):
    return list(db.execute("SELECT target_kind,target_id,role FROM refs WHERE owner_kind=? AND owner_id=? ORDER BY ordinal",(kind,i)))

def target_relation(db,i):
    row=db.execute("SELECT tags FROM objects WHERE kind='relation' AND id=?",(i,)).fetchone()
    return None if not row else (json.loads(row[0]),members(db,"relation",i))

def run(old,db):
    source=manifest(old)
    if source["source_sha256"]!=H26: raise ValueError("not the exact unmodified H26 XML")
    indexed=manifest(db)
    outcomes=Counter(); reasons=Counter(); comparison=Counter(); n=0
    for rid,raw in old.execute("SELECT id,tags FROM objects WHERE kind='relation' AND json_extract(tags,'$.type')='restriction'"):
        t=json.loads(raw)
        if set(t)!={"type","restriction"} or t["restriction"] not in POINT: continue
        ms=members(old,"relation",rid)
        roles=[(k,r) for k,i,r in ms]; canonical=[("way","from"),("node","via"),("way","to")]
        if roles==canonical or sorted(roles)!=sorted(canonical): continue
        m={r:i for k,i,r in ms}
        if m["from"]==m["to"]: continue
        n+=1
        tr=target_relation(db,rid)
        if tr is None: comparison["RELATION_NOT_IN_TARGET"]+=1;continue
        tags,mem=tr
        if (tags,mem)==(t,ms): comparison["ORDERED_SOURCE_RECORD_UNCHANGED"]+=1
        elif tags==t and sorted(mem)==sorted(ms): comparison["ONLY_MEMBER_ORDER_CHANGED"]+=1
        else: comparison["RELATION_CHANGED_REQUIRES_READMISSION"]+=1;continue
        arms=[]
        for side in ("from","to"):
            ns=[i for k,i,r in members(db,"way",m[side]) if k=="node"]
            if len(ns)<2 or m["via"] not in (ns[0],ns[-1]) or ns.count(m["via"])!=1:
                break
            neighbor=ns[1] if ns[0]==m["via"] else ns[-2]
            arms.append((neighbor,m["via"]) if side=="from" else (m["via"],neighbor))
        if len(arms)!=2 or arms[0][0]==arms[0][1] or arms[1][0]==arms[1][1]:
            outcomes["ARM_NOT_ESTABLISHED"]+=1;continue
        legs=[dict(way=m["from"],a=arms[0][0],b=arms[0][1],start=500_000,end=1_000_000),
              dict(way=m["to"],a=arms[1][0],b=arms[1][1],start=0,end=500_000)]
        q=inspect_sequence(db,legs)
        own=[h for h in q["evaluated_node_turns"] if h["relation"]==rid]
        if own and len(own)==1:
            if own[0]["blocks"]!=tags["restriction"].startswith("no_"): raise AssertionError("raw member rule mismatch")
            outcomes["OWN_RULE_REJECTS_NAMED_EXIT" if own[0]["blocks"] else "OWN_RULE_REQUIRES_NAMED_EXIT"]+=1
        else: outcomes["OWN_RULE_UNRESOLVED"]+=1
        reasons.update(set(h["reason"] for h in q["reasons"]))
    if n!=20: raise ValueError("historical 20-candidate selection did not reproduce")
    return dict(exact_base_source_sha256=H26,target_source_sha256=indexed["source_sha256"],
                snapshot_index_sha256=indexed["index_sha256"],candidate_count=n,comparison=dict(comparison),
                local_source_arm_evidence=dict(outcomes),reason_occurrences_by_candidate=dict(reasons),
                routes_computed=0,drivable_permissions_issued=0,real_MP0_emitted=False,native_criteria_promoted=[])

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline");p.add_argument("target");a=p.parse_args()
    with open_index(a.baseline) as old,open_index(a.target) as new:
        print(json.dumps(run(old,new),sort_keys=True,indent=2))
