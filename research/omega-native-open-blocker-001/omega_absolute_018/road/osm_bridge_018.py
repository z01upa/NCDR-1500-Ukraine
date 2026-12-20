#!/usr/bin/env python3
"""Preserve OSM source evidence and project only attested fictional road cases."""
from __future__ import annotations

import argparse
from collections import defaultdict
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
import re
from pathlib import Path
import sys
from xml.etree import ElementTree as ET

from mp0_container_018 import (canonical, digest, compile_profile, source_file, write_profile,
                               report, UnrepresentedPolicy, HOLD)

MAX_XML = 2_000_000
SOURCE_SCHEMA = "omega017-shared-fictional-source-v1"
SOURCE_SCOPE = "FICTIONAL DECODED ROAD TRANSACTION; NON_DRIVABLE"
KINDS = ("node","way","relation")
TURNS = {
    "no_left_turn":"no_turn", "no_right_turn":"no_turn", "no_straight_on":"no_turn",
    "only_left_turn":"only_turn", "only_right_turn":"only_turn","only_straight_on":"only_turn",
}
CONFIG_SCHEMA = "omega018-explicit-reviewed-fictional-osm-bridge-v1"
CLASSES = {(4,0),(5,3),(7,1),(10,0)}
WAY_ROADS = frozenset(("motorway","motorway_link","trunk","trunk_link","primary","primary_link",
                      "secondary","secondary_link","tertiary","tertiary_link","residential",
                      "living_street","unclassified","service","road"))
POLICY_FIELDS = frozenset(("access","agricultural","bicycle","bus","barrier","bridge","crossing","emergency",
                          "foot","ford","goods","hazmat","hgv","horse","junction","lanes","layer","maxaxleload",
                          "maxheight","maxlength","maxspeed","maxweight","maxwidth","mofa","moped","motorcar",
                          "motor_vehicle","motorcycle","oneway","overtaking","psv","restriction","service",
                          "surface","toll","tracktype","traffic_calming","tunnel","turn","vehicle","except"))


def need(ok,why):
    if not ok:
        raise ValueError(why)


def decimal(text, cap):
    need(type(text) is str and re.fullmatch(r"-?[0-9]{1,3}(?:\.[0-9]{1,12})?",text) is not None,
         "unsupported WGS84 coordinate lexical format")
    d = Decimal(text)
    need(-cap <= d <= cap,"OSM coordinate outside legal WGS84")
    return int((d*100_000).to_integral_value(rounding=ROUND_HALF_EVEN))


def identifier(text,limit=1<<62):
    need(type(text) is str and re.fullmatch(r"[1-9][0-9]{0,18}",text) is not None and int(text)<=limit,
         "not a bounded positive source identity")
    return int(text)


def base36(n):
    digit = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if not n:
        return "0"
    chars = []
    while n:
        n, m = divmod(n,36)
        chars.append(digit[m])
    return "".join(reversed(chars))


def parse_osm(raw):
    """Read a bounded snapshot. Do not normalize missing versions or lose ordered members/tags."""
    need(type(raw) is bytes and 0<len(raw)<=MAX_XML and b"\0" not in raw and
         all(x not in raw.upper() for x in (b"<!DOCTYPE", b"<!ENTITY")),
         "bounded plain OSM XML only")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError("malformed OSM XML") from exc
    need(root.tag=="osm" and root.get("version")=="0.6" and not (root.text or "").strip(),
         "ordinary OSM 0.6 root required")
    result = {k:{} for k in KINDS}
    bounds = None
    for obj in root:
        kind = obj.tag
        need(not (obj.tail or "").strip(), "stray source body text")
        if kind=="bounds":
            fields=("minlon","minlat","maxlon","maxlat")
            need(bounds is None and set(obj.attrib)==set(fields) and not len(obj)
                 and not (obj.text or "").strip(),"invalid or duplicate bounds")
            bounds = [obj.attrib[k] for k in fields]
            w,s,e,n = (decimal(a,c) for a,c in zip(bounds,(180,90,180,90),strict=True))
            need(w<e and s<n,"collapsed/inverted OSM lattice bounds")
            continue
        need(kind in result and obj.get("visible","true")=="true" and not (obj.text or "").strip(),
             "unknown/deleted OSM source object")
        ident = identifier(obj.get("id"))
        need(ident not in result[kind] and sum(map(len,result.values())) < 16_384,"duplicate or oversized OSM object set")
        ver = obj.get("version")
        v = identifier(ver,1<<30) if ver is not None else None
        tags,refs,members = {},[],[]
        for x in obj:
            need(not len(x) and not (x.text or "").strip() and not (x.tail or "").strip(),
                 "nonempty or nested OSM leaf")
            if x.tag=="tag":
                need(set(x.attrib)=={"k","v"} and 0<len(x.attrib["k"])<=128 and
                     len(x.attrib["v"])<=1024 and x.attrib["k"] not in tags and len(tags)<96,
                     "malformed or duplicate OSM tag")
                tags[x.attrib["k"]]=x.attrib["v"]
            elif x.tag=="nd":
                need(kind=="way" and set(x.attrib)=={"ref"} and len(refs)<8192,"wrong ordered source reference")
                refs.append(identifier(x.attrib["ref"]))
            elif x.tag=="member":
                need(kind=="relation" and set(x.attrib)=={"type","ref","role"} and x.attrib["type"] in KINDS
                     and len(x.attrib["role"])<=128 and len(members)<512,"wrong ordered relation member")
                members.append([x.attrib["type"],identifier(x.attrib["ref"]),x.attrib["role"]])
            else:
                raise ValueError("unknown OSM source leaf")
        info = dict(type=kind,id=ident,version=v,tags=tags,members=members)
        if kind=="node":
            xy=[obj.get("lon"),obj.get("lat")]
            info.update(coordinate_text=xy,quantized_xy=[decimal(a,c) for a,c in zip(xy,(180,90),strict=True)])
        elif kind=="way":
            info["ordered_nodes"]=refs
            need(len(refs)>=2 or "highway" not in tags, "short source highway")
        result[kind][ident]=info
    need(result["node"] and result["way"],"snapshot has no road source")
    return dict(source_sha256=digest(raw),bounds=bounds,groups=result,
                source_objects_sha256=group_fingerprint(result),
                attribution="© OpenStreetMap contributors, ODbL 1.0 (real OSM inputs only)")


def group_fingerprint(groups):
    return digest(canonical([o for k in KINDS for _,o in sorted(groups[k].items())]))


def checked_groups(parsed):
    groups=parsed["groups"]
    need(type(groups) is dict and set(groups)==set(KINDS) and
         group_fingerprint(groups)==parsed["source_objects_sha256"],
         "parsed source changed after capture")
    return groups


def policy(o):
    tags = o["tags"]
    selected = {k:v for k,v in tags.items() if set(k.split(":")) & POLICY_FIELDS or k.endswith(":conditional")}
    if o["type"]=="relation" and tags.get("type","").startswith("restriction"):
        selected["type"]=tags["type"]
    return selected


def audit(parsed):
    g=checked_groups(parsed)
    read = [o for k in KINDS for _,o in sorted(g[k].items())]
    restrictions = [dict(o,policy_keys=sorted(policy(o))) for o in read if policy(o)]
    road_ways = sum(1 for o in g["way"].values() if o["tags"].get("highway") in WAY_ROADS)
    missing = [[o["id"],i] for o in g["way"].values() for i in o["ordered_nodes"] if i not in g["node"]]
    absent = [f'{o["type"]}/{o["id"]}' for o in read if o["version"] is None]
    coords = defaultdict(list)
    for k,o in g["node"].items():
        coords[tuple(o["quantized_xy"])].append(k)
    coincident = [sorted(ids) for _,ids in sorted(coords.items()) if len(ids)>1]
    return dict(schema="omega018-osm-evidence-v1",release=HOLD,attribution=parsed["attribution"],
                snapshot_sha256=parsed["source_sha256"],bounds=parsed["bounds"],
                object_counts={k:len(g[k]) for k in KINDS},source_objects_sha256=digest(canonical(read)),
                canonically_retained_policy_count=len(restrictions),policy_records=restrictions,highway_ways=road_ways,
                missing_way_refs=missing,missing_versions=absent,coincident_xy_candidates=coincident,
                author_identity_inferred=False,native_traffic_permission_proven=False)


def same_keys(obj, *keys):
    return type(obj) is dict and set(obj)==set(keys)


def build_layouts(nodes, edges):
    """Synthesize two deterministic storage permutations, independently of policy/addresses."""
    arms, parcels = defaultdict(list),defaultdict(list)
    lookup = {n[0]:n for n in nodes}
    for label,a,b,*_ in edges:
        arms[a].append(label)
        arms[b].append(label)
        for p in sorted({lookup[a][1],lookup[b][1]}):
            parcels[p].append(label)
    forward = dict(edge_order={p:sorted(rows) for p,rows in parcels.items()},
                   arm_order={p:sorted(rows) for p,rows in arms.items()})
    reverse = dict(edge_order={p:sorted(rows,reverse=True) for p,rows in parcels.items()},
                   arm_order={p:sorted(rows,reverse=True) for p,rows in arms.items()})
    return {"A":forward,"B":reverse}


def reviewed_fictional(parsed, config):
    """Project a deliberately unequivocal bounded model, not arbitrary real OSM."""
    need(same_keys(config,"schema","source_sha256","fixture_author",
                   "parcels","nodes","ways","address_claims") and config["schema"]==CONFIG_SCHEMA
         and config["fixture_author"]=="FICTIONAL OMEGA018 CONTROL, NOT FOR DRIVING"
         and parsed["source_sha256"]==config["source_sha256"],
         "exact reviewed fictional source declaration required")
    g=checked_groups(parsed)
    need(2<=len(g["node"])<=96 and 1<=len(g["way"])<=128 and
         all(o["version"] is not None for group in g.values() for o in group.values()),
         "missing source versions or outside bounded fictional model")
    need(all(o["tags"].get("highway") in WAY_ROADS and o["tags"].get("area","no")=="no" for o in g["way"].values()),
         "unqualified way; no inferred native road class")
    need(set(config["nodes"])=={str(k) for k in g["node"]} and
         set(config["ways"])=={str(k) for k in g["way"]},"source assignment must cover every exact object")
    need(type(config["parcels"]) is dict and 2<=len(config["parcels"])<=16,"bounded partition assignments")
    nodes,edges,names,by_edge,roads = [],[],{}, {},{}
    nreg = {}
    declared_nodes = config["nodes"]
    for k,o in sorted(g["node"].items()):
        p,z=declared_nodes[str(k)]
        need(p in config["parcels"] and type(z) is int and -128<=z<=127,"source needs an explicit signed level/partition")
        token = "N"+base36(k)
        row = [token,p,*o["quantized_xy"],z,k,o["version"]]
        nodes.append(row)
        nreg[k]=row
    for k,o in sorted(g["way"].items()):
        profile=config["ways"][str(k)]
        need(same_keys(profile,"street_id","name","suffix","class") and type(profile["class"]) is list
             and tuple(profile["class"]) in CLASSES,"typed road selector must be an explicit supported declaration")
        refs=o["ordered_nodes"]
        need(2<=len(refs)<=97 and set(refs)<=set(nreg),"missing ordered way node")
        display = profile["name"]+(" "+profile["suffix"] if profile["suffix"] else "")
        need(o["tags"].get("name")==display,"recorded road name differs from its declared attributed spelling")
        row = [profile["street_id"],profile["name"],profile["suffix"]]
        need(roads.setdefault(profile["street_id"],row)==row,"inconsistent named street RD declaration")
        copies = []
        for i,(a,b) in enumerate(zip(refs,refs[1:])):
            edge = "W"+base36(k)+"_S"+base36(i)
            row = [edge,nreg[a][0],nreg[b][0],*profile["class"],k,o["version"],i]
            edges.append(row)
            copies.append(row)
            by_edge[edge]=profile["street_id"]
        names[k]=copies
    streets=[dict(rd=i,street_id=r[0],stem=r[1],suffix=r[2])
             for i,(_,r) in enumerate(sorted(roads.items()))]
    idx={r["street_id"]:r["rd"] for r in streets}
    records,ledger = [],[]
    for kind in KINDS:
        for k,o in sorted(g[kind].items()):
            tags=policy(o)
            if not tags:
                continue
            record_kind, binding = "hold", None
            reason = "not-an-unambiguous-confirmed-local-policy"
            parts = o["members"]
            if kind=="way" and set(tags)=={"oneway"} and tags["oneway"] in ("yes","-1") and len(names[k])==1:
                record_kind="veto_departure"
                binding=[names[k][0][0], int(tags["oneway"]=="yes")]
                reason="single-source-occurrence-and-direction"
            elif kind=="relation" and o["tags"]=={"type":"restriction","restriction":tags.get("restriction")} and (
                tags.get("restriction") in TURNS and len(parts)==3 and
                [(a,c) for a,b,c in parts]==[("way","from"),("node","via"),("way","to")] and parts[1][1] in nreg
            ):
                at=nreg[parts[1][1]][0]
                ends=[[(x[0],x[1:3].index(at)) for x in names.get(w,[]) if at in x[1:3]]
                      for w in (parts[0][1],parts[2][1])]
                if all(len(v)==1 for v in ends) and ends[0][0][0]!=ends[1][0][0]:
                    record_kind=TURNS[tags["restriction"]]
                    binding=[at,*[list(v[0]) for v in ends]]
                    reason="one-exact-typed-local-arm-of-each-source-member"
            # Original full record digest and ordered members stay in provenance.
            # The constrained wire incumbent only reads relevant normalized fields.
            keep = dict(type=kind,id=k,version=o["version"],tags=tags,members=parts)
            records.append(dict(kind=record_kind,binding=binding,original=keep))
            ledger.append(dict(id=f'{kind}/{k}/{o["version"]}',outcome=record_kind,reason=reason,
                               original_record_sha256=digest(canonical(o)),policy_record=keep))
    need(len(edges)<=256,"outside bounded physical road profile")
    bound_edges = {r[0] for r in edges}
    address = []
    for c in config["address_claims"]:
        need(same_keys(c,"claim","way","segment","side","number","xy","doorway_xy") and
             type(c["way"]) is type(c["segment"]) is int and c["way"]>0 and c["segment"]>=0,
             "address evidence must name the exact directed OSM way occurrence")
        road = "W"+base36(c["way"])+"_S"+base36(c["segment"])
        need(road in bound_edges,"address references a nonexistent road occurrence")
        address.append({**{k:v for k,v in c.items() if k not in {"way","segment"}},"edge":road})
    source=dict(schema=SOURCE_SCHEMA,scope=SOURCE_SCOPE,nodes=nodes,edges=edges,
                parcels=config["parcels"],layouts=build_layouts(nodes,edges),records=records,
                streets=streets,street_by_edge={k:idx[v] for k,v in sorted(by_edge.items())},
                address_claims=address)
    return source,ledger


def read_config(path):
    import json
    def unique(pairs):
        d=dict(pairs)
        need(len(d)==len(pairs),"duplicate configuration key")
        return d
    def bad_constant(s):
        raise ValueError("nonfinite configuration token: "+s)
    return json.loads(source_file(path,100_000),object_pairs_hook=unique,parse_constant=bad_constant)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",required=True,type=Path)
    p.add_argument("--expected-sha256",required=True)
    p.add_argument("--config",type=Path)
    p.add_argument("--base16",type=Path)
    p.add_argument("--base17",type=Path)
    p.add_argument("--output",type=Path)
    p.add_argument("--layout",choices=("A","B"),default="A")
    p.add_argument("--strict",action="store_true")
    a=p.parse_args(argv)
    try:
        raw=source_file(a.source,MAX_XML)
        need(digest(raw)==a.expected_sha256,"wrong pinned OSM bytes")
        x=parse_osm(raw)
        receipt=audit(x)
        if a.config is not None:
            need(a.base16 and a.base17 and a.output,"fictional compile needs both checkout roots and fresh held output")
            src,ledger=reviewed_fictional(x,read_config(a.config))
            mp0,b,_=compile_profile(a.base17,a.base16,src,a.layout,strict=a.strict)
            checked=write_profile(a.output,mp0,b,base17=a.base17)
            receipt.update(projected_source_sha256=digest(canonical(src)),projected=ledger,mp0=report(checked))
        else:
            need(a.output is None and not a.strict,"evidence-only OSM import cannot write a navigation resource")
        sys.stdout.buffer.write(canonical(receipt))
        return 0
    except UnrepresentedPolicy as e:
        print("held:",e,file=sys.stderr)
        return 3
    except (OSError,ValueError,TypeError,IndexError,KeyError,AttributeError,InvalidOperation) as e:
        print("refused:",e,file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
