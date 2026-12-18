"""H9 lab geography planning. This module never builds native region records."""
from hashlib import sha256
import json
import re

HASH=re.compile(r"[a-f0-9]{64}")


def fingerprint(value):
    return sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def compile_plan(spec, *, approved_plan, known_ids):
    fields={"edition","cty_sha256","city_ids","cny_for_city","stt_for_cny"}
    if type(spec) is not dict or set(spec)!=fields or fingerprint(spec)!=approved_plan:
        raise ValueError("unapproved author graph")
    cities=spec["city_ids"]
    lower_edge=spec["cny_for_city"]
    upper_edge=spec["stt_for_cny"]
    if type(spec["edition"]) is not str or not spec["edition"] or type(spec["cty_sha256"]) is not str or not HASH.fullmatch(spec["cty_sha256"]):
        raise ValueError("invalid edition or CTY receipt")
    if (type(cities) is not list or not 1<=len(cities)<=65536 or
        any(type(x) is not str or not x for x in cities) or len(set(cities))!=len(cities)):
        raise ValueError("invalid source roster")
    if type(lower_edge) is not dict or set(lower_edge)!=set(cities):
        raise ValueError("missing or surplus city targets")
    if any(type(k) is not str or not k for k in lower_edge.values()):
        raise ValueError("invalid lower target")
    lower=list(dict.fromkeys(lower_edge[x] for x in cities))
    if type(upper_edge) is not dict or set(upper_edge)!=set(lower):
        raise ValueError("missing or surplus CNY targets")
    if any(type(k) is not str or not k for k in upper_edge.values()):
        raise ValueError("invalid upper target")
    upper=list(dict.fromkeys(upper_edge[x] for x in lower))
    if not set(cities+lower+upper)<=set(known_ids):
        raise ValueError("unreviewed source identity")
    li={k:i for i,k in enumerate(lower)}
    ui={k:i for i,k in enumerate(upper)}
    refs=[li[lower_edge[k]] for k in cities]
    groups=[ui[upper_edge[k]] for k in lower]
    path=[groups[i] for i in refs]
    if path!=sorted(path):
        raise ValueError("noncontiguous groups; cannot reorder pinned CTY")
    return {"edition":spec["edition"],"cty_sha256":spec["cty_sha256"],"approved_plan":approved_plan,
            "city_ids":cities[:],"cny_ids":lower,"stt_ids":upper,"city_to_cny":refs,
            "cny_to_stt":groups,"scope":"AUTHOR_GEOGRAPHY_ONLY","stt_plus_60_native":None,
            "native_accepted":False,"release":"NO_GO"}
