"""Verify retained source turn structure against exact held MP0/FEA/address lineage, offline."""
from __future__ import annotations
import argparse
from copy import deepcopy
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys

BASE="bb77e78e59eed93179345b1d4cd2a11f5c69a387"
MP0="d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
SOURCE="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
CHAIN="1290522d49e49c26b34a76b3e8e0d7bd347c3d6164028024ced9e8b50d9749e2"
TURNS="7a059a463587b557edb51eb01344bff0037227134bd127d7f71e760fcf0a8ad0"
ROWS="72a50247a54730db7416bcf622b1a930c23f5a1caf55ae678b1b014ac2f3f49c"


def check(ok,msg):
    if not ok:
        raise ValueError(msg)


def sha(b):
    return sha256(b).hexdigest()


def canon(x):
    return json.dumps(x,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(",",":")).encode("ascii")


def one_json(raw):
    def no_alias(pairs):
        out=dict(pairs)
        check(len(out)==len(pairs),"duplicate JSON")
        return out
    return json.loads(raw,object_pairs_hook=no_alias)


def actual(path,cap=8*2**20):
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        check(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=cap,"wrong extent/type/alias")
        raw=f.read(cap+1)
        check(len(raw)==s.st_size,"changed extent")
        return raw


def rows(capsule):
    check(capsule.is_dir() and not capsule.is_symlink() and capsule.name.endswith(".NON_DRIVABLE"),
          "not a real disabled capsule")
    check((capsule/"private").is_dir() and not (capsule/"private").is_symlink() and
          (capsule/"held").is_dir() and not (capsule/"held").is_symlink(),"symlink parent")
    raw=actual(capsule/"RESOURCE-CHAIN-009.json")
    check(sha(raw)==CHAIN,"not exact verified 009 transaction")
    root=one_json(raw)
    check(root["release"]=="NO_GO" and root["graph_mp0_sha256"]==MP0 and root["source_osm_sha256"]==SOURCE and
          root["emitted_full_pdx"] is False and root["roads_access_turns_or_route_admitted"] is False,
          "improper graph/scope")
    for role,witness in root["roles"].items():
        f=witness["artifact"]
        if f is not None:
            path="held/"+role+".NON_DRIVABLE.lab"
            check(f["path"]==path and witness["native_accepted"] is False,"unexpected physical namespace")
            blob=actual(capsule/path)
            check(len(blob)==f["bytes"] and sha(blob)==f["sha256"],"mismatched held resource")
    scope=root["source_and_physical_s5_scope"]
    mapping={}
    digest=sha256()
    for n,shard in enumerate(scope["private_shards"]):
        path=f"private/S5-KEYS-{n:03d}.NON_DRIVABLE.jsonl"
        check(shard["path"]==path,"invalid private shard path")
        binary=actual(capsule/path)
        check(len(binary)==shard["bytes"] and sha(binary)==shard["sha256"],"changed private key shard")
        digest.update(binary)
        lines=binary.splitlines()
        check(len(lines)==shard["rows"],"changed shard count")
        for line in lines:
            row=one_json(line)
            check(canon(row)==line,"noncanonical premise")
            k=tuple(row["source"][:3])
            check(k not in mapping,"duplicate OSM version+ordinal")
            mapping[k]=row
    check(digest.hexdigest()==ROWS and len(mapping)==114653,"incomplete private exact source identities")
    return mapping,root


def directed_steps(path,mapping):
    check(type(path) is list and 2<=len(path)<=1024,"invalid restriction witness length")
    out=[]
    for w,v,ordinal,sign,s5sign,copy_ids in path:
        key=(w,v,ordinal)
        check(all(type(x) is int for x in (w,v,ordinal,sign,s5sign)) and key in mapping and sign in (-1,1),
              "unknown occurrence or direction")
        exact=mapping[key]
        _,_,_,a,b=exact["source"]
        check(s5sign==(sign if a<b else -sign),"storage orientation disagrees with source order")
        keys=[row[:2] for row in exact["copies"]]
        check(type(copy_ids) is list and len(copy_ids) in (1,2) and sorted(copy_ids)==sorted(keys),
              "restriction witness misses or reuses a physical slot")
        first,last=(a,b) if sign==1 else (b,a)
        if out:
            check(out[-1][2]==first,"source node discontinuity")
        out.append((exact,first,last))
    return out


def summarize(capsule,turns):
    mapping,chain=rows(capsule)
    check(turns.is_dir() and not turns.is_symlink() and turns.name.endswith(".NON_DRIVABLE"),"not real binding directory")
    receipt=one_json(actual(turns/"BINDING-RECEIPT.json"))
    check(receipt["schema"]=="omega006-private-road-ir-to-mp0-binding-v1" and
          receipt["release"]=="NO_GO" and receipt["osm_source_sha256"]==SOURCE and
          receipt["exact_mf005_mp0_sha256"]==MP0 and receipt["turn_ndjson_sha256"]==TURNS and
          receipt["native_rules_known_or_encoded"] is False,"wrong historical witness scope")
    raw=actual(turns/"TURN-WITNESSES.private.ndjson")
    check(sha(raw)==TURNS,"unmatched exact source restriction witness")
    stats=Counter()
    shapes=Counter()
    named_city_pair=Counter()
    used=set()
    measured_negatives={}
    ledger=sha256()
    for line in raw.splitlines():
        ident, value, scope, path=one_json(line)
        check(type(ident) is int and ident not in used and type(value) is str and type(scope) is str,
              "unexpected or duplicate relation identity")
        used.add(ident)
        steps=directed_steps(path,mapping)
        if not measured_negatives:
            j=next((i for i,x in enumerate(path) if len(x[5])==2),None)
            if j is not None:
                for change,error in (("removed_one_reciprocal_slot","misses or reuses"),
                                     ("flipped_storage_direction","storage orientation"),
                                     ("wrong_source_revision","unknown occurrence")):
                    wrong=deepcopy(path)
                    if change=="removed_one_reciprocal_slot":
                        wrong[j][5].pop()
                    elif change=="flipped_storage_direction":
                        wrong[j][4]*=-1
                    else:
                        wrong[j][1]=0
                    try:
                        directed_steps(wrong,mapping)
                    except ValueError as exc:
                        check(error in str(exc),"unrelated exact negative failure")
                        measured_negatives[change]=str(exc)
                    else:
                        raise ValueError("mutated exact witness was accepted")
        names=[x[0]["copies"][0][3] for x in steps]
        cities=[x[0]["copies"][0][4] for x in steps]
        stats["turn_paths"]+=1
        stats["path_steps"]+=len(steps)
        stats["steps_on_named_S7"]+=sum(r is not None for r in names)
        stats["has_interparcel_step"]+=any(len(x[0]["copies"])>1 for x in steps)
        stats["headed_by_distinct_named_RD"]+=names[0] is not None and names[-1] is not None and names[0]!=names[-1]
        stats["same_RD_on_first_and_last_step"]+=names[0] is not None and names[0]==names[-1]
        stats["name_missing_on_first_or_last_step"]+=names[0] is None or names[-1] is None
        if cities[0] is not None and cities[-1] is not None:
            named_city_pair[str(cities[0])+":"+str(cities[-1])]+=1
        shapes["no_" if value.startswith("no_") else "only_" if value.startswith("only_") else "other"]+=1
        observed=[[e["source"],start,end,e["copies"]] for e,start,end in steps]
        ledger.update(canon([ident,observed])+b"\n")
    check(len(used)==1293 and stats["has_interparcel_step"]==55 and len(measured_negatives)==3,"wrong exact structural corpus")
    return {"schema":"omega009-h26-turn-structural-crosscheck-v1","base_commit":BASE,"release":"NO_GO",
            "graph_mp0_sha256":MP0,"source_osm_sha256":SOURCE,"resource_chain_sha256":CHAIN,
            "selected_fea_sha256":chain["roles"]["FEA"]["artifact"]["sha256"],
            "private_turn_witness_sha256":TURNS,"private_physical_key_rows_sha256":ROWS,
            "joint_turn_physical_key_and_rd_cty_digest":ledger.hexdigest(),
            "structural_counters":dict(sorted(stats.items())),
            "tag_family_counters":dict(sorted(shapes.items())),
            "negatives_on_actual_resolved_relation":measured_negatives,
            "typed_end_city_pair_counters":dict(sorted(named_city_pair.items())),
            "excised_or_unsupported_relations_admitted":False,
            "physical_copies_checked_exactly":True,"route_or_access_permission":False,
            "wire_turn_restrictions_emitted":False,"live_provider_or_route_observed":False}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--capsule",type=Path,required=True)
    p.add_argument("--turns",type=Path,required=True)
    try:
        print(json.dumps(summarize(**vars(p.parse_args())),sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError,TypeError) as exc:
        sys.exit("BLOCKED (NO_GO): "+str(exc))
