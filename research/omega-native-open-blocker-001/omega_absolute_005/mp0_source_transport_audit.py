"""Compare exact author's OSM source transport intent with frozen MP0 fields.

This audit never routes, assigns legal access, or writes native road flags.
It publishes counts and digests only; no actual node IDs, coordinates or OSM tags.
"""
import argparse
from collections import Counter, defaultdict
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile
from xml.etree import ElementTree as ET

from mp0_full_readback import BASE,CANDIDATE,OSM,SIZE,archive_inputs,canon,digest,json_strict,parse_wire,regular

KIT = "a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
MODES = ("motorcar","motor_vehicle","vehicle","access")
DIR = ("oneway:motorcar","oneway:motor_vehicle","oneway:vehicle","oneway")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def classified_tags(tags):
    """Separate explicit source syntax from unresolved automotive semantics."""
    bare = next((tags[k] for k in DIR if k in tags),None)
    access = next((tags[k] for k in MODES if k in tags),None)
    state = {"yes":"explicit_forward","1":"explicit_forward","true":"explicit_forward",
             "-1":"explicit_reverse","no":"explicit_both","0":"explicit_both","false":"explicit_both"}
    context = tuple(k for k in tags if k.startswith(("oneway:","access:","vehicle:",
                                                      "motor_vehicle:","motorcar:")))
    conditional = any(k.endswith(":conditional") or ":forward" in k or ":backward" in k
                      for k in context)
    directional = state.get(bare, "unrecognized" if bare is not None else "direction_unspecified")
    if conditional:
        directional = "conditional_or_directional_unresolved"
    elif bare is None and tags.get("junction") in ("roundabout","circular"):
        directional = "junction_default_not_resolved"
    elif bare is None and tags.get("highway") in ("motorway","motorway_link"):
        directional = "motorway_default_not_resolved"
    access_status = ("explicit_no" if access=="no" else "explicit_yes" if access=="yes"
                     else "unspecified" if access is None else "other_value_not_resolved")
    return directional, access_status


def read_source(path, used_ways):
    kit,_=regular(path,18_791_506)
    need(digest(kit)==KIT,"expected exact local H26 inputs")
    with ZipFile(BytesIO(kit)) as z:
        i=z.getinfo("DUAL-SOURCE.osm")
        need(i.file_size==91_132_112,"source file extent")
        raw=z.read(i)
    need(digest(raw)==OSM,"wrong source XML hash")
    # The XML input is exactly pinned before parsing. This does not make it an
    # authoritative, complete, or temporally current source of legal restrictions.
    ways, rels = {}, []
    stream=ET.iterparse(BytesIO(raw),events=("start","end"))
    _,root=next(stream)
    need(root.tag=="osm","not source OSM")
    depth=1
    for event,el in stream:
        if event=="start":
            depth+=1
            continue
        if depth==2:
            if el.tag=="way" and int(el.attrib["id"]) in used_ways:
                key=int(el.attrib["id"])
                tags = {t.attrib["k"]:t.attrib["v"] for t in el.findall("tag")}
                refs = tuple(int(n.attrib["ref"]) for n in el.findall("nd"))
                need(key not in ways and len(refs)>1,"duplicated or degenerate source way")
                ways[key]=(refs,classified_tags(tags))
            elif el.tag=="relation":
                tags = {t.attrib["k"]:t.attrib["v"] for t in el.findall("tag")}
                if tags.get("type","").startswith("restriction"):
                    rels.append((tags,tuple((m.attrib["type"],int(m.attrib["ref"]),m.attrib.get("role",""))
                                             for m in el.findall("member"))))
            root.remove(el)
        depth-=1
    need(set(ways)==used_ways, "frozen source way IDs not all recovered")
    return ways,rels


def main_audit(candidate, frozen, kit):
    blob,_=regular(candidate,SIZE)
    need(digest(blob)==CANDIDATE,"wrong detached MP0 revision")
    parcels,_,_,_=parse_wire(blob)
    _,_,raw,_,_,_=archive_inputs(frozen)
    doc=json_strict(raw)
    records=doc["records"]
    ways,rels=read_source(kit,{r[0] for r in records})
    logical=Counter()
    physical=Counter()
    access=Counter()
    signature=defaultdict(Counter)
    degree=Counter()
    touches=defaultdict(Counter)
    included=defaultdict(set)
    boundary=Counter()
    for w,i,a,b,forward,_,_,copies in records:
        refs, (direction, source_access)=ways[w]
        need(refs[i:i+2]==(a,b) and forward is (a<b)
             and i not in included[w], "source occurrence changed")
        included[w].add(i)
        degree.update((a,b))
        touches[w].update((a,b))
        logical[direction]+=1
        access[source_access]+=1
        for p,e,*_ in copies:
            flags,detail,_,_=parcels[p].edge[e]
            physical[direction]+=1
            signature[direction][f"{flags&~0x3000:04x}:{detail.hex()}"]+=1
        boundary[direction]+=len(copies)==2
    source_neighbours=Counter()
    missing_neighbour=0
    for w,(refs,_) in ways.items():
        for i,(a,b) in enumerate(zip(refs,refs[1:])):
            if a==b: continue
            source_neighbours.update((a,b))
            missing_neighbour+=i not in included[w]
    dead=[n for n,d in degree.items() if d==1]
    cut_dead=sum(source_neighbours[n]>1 for n in dead)
    turn=Counter()
    kind=Counter()
    for tags,members in rels:
        frm=tuple(ref for t,ref,r in members if t=="way" and r=="from")
        to=tuple(ref for t,ref,r in members if t=="way" and r=="to")
        via=tuple((t,ref) for t,ref,r in members if r=="via")
        if not (set(frm+to)&ways.keys()):
            turn["none_of_from_or_to_is_in_candidate"]=turn["none_of_from_or_to_is_in_candidate"]+1
            continue
        turn["at_least_one_from_or_to_is_in_candidate"]+=1
        val=tags.get("restriction","")
        kind["only_class" if val.startswith("only_") else "no_class" if val.startswith("no_")
             else "other_or_mode_specific"]+=1
        turn["conditional_or_except_metadata"]+=any(k.endswith(":conditional") or k=="except" for k in tags)
        if len(frm)==len(to)==len(via)==1 and via[0][0]=="node":
            key=via[0][1]
            # The ordinal/role and matching endpoint matter. A matching XY is
            # not enough, and two choices on the same road are kept ambiguous.
            if touches[frm[0]][key] and touches[to[0]][key]:
                turn["simple_via_node_with_both_legs_touching_candidate"]+=1
                if touches[frm[0]][key]==touches[to[0]][key]==1:
                    turn["simple_via_node_unambiguous_source_arms_only"]+=1
            else:
                turn["simple_via_node_with_a_missing_candidate_leg"]+=1
        else:
            turn["multiple_legs_or_via_way_outside_simple_audit"]+=1
    need(sum(logical.values())==114653 and sum(physical.values())==116090
         and sum(boundary.values())==1437,"candidate projection coverage")
    native_nonrole={k for x in signature.values() for k in x}
    positives=sum(logical[k] for k in ("explicit_forward","explicit_reverse"))
    need(len(native_nonrole)==1 and positives>0 and logical["explicit_both"]>0,
         "expected source direction labels proving a uniform frozen-wire field")
    return {"schema":"mf005-exact-source-transport-qualification-v1","base_commit":BASE,
            "release":"NO_GO","frozen_source_osm_sha256":OSM,"candidate_mp0_sha256":CANDIDATE,
            "source_way_count":len(ways),"source_explicit_direction_counts":dict(logical),
            "source_explicit_access_counts":dict(access),
            "physical_word_counts_by_source_direction":dict(physical),
            "interparcel_logical_counts_by_source_direction":dict(boundary),
            "distinct_s5_nonlocality_flag_and_detail_patterns":len(native_nonrole),
            "s5_nonlocality_pattern_partition_by_source_direction":signature,
            "degrees_in_selected_undirected_source_graph":dict(Counter(degree.values())),
            "degree_1_has_another_adjacent_pair_in_retained_source_way_domain":cut_dead,
            "adjacent_non_self_pairs_absent_within_retained_source_ways":missing_neighbour,
            "caution_on_apparent_dead_ends":"absent source pair not assumed real, legal or encodable; source snapshot bounded",
            "turn_restriction_relation_count_snapshot":len(rels),
            "turn_relation_projection":dict(turn),"source_relation_kind":dict(kind),
            "legal_access_or_current_status_established":False,
            "native_route_or_turn_acceptance_established":False,
            "direction_and_restrictions_written":False,"native_writer_enabled":False}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("candidate","frozen","kit"):
        p.add_argument(name,type=Path)
    print(json.dumps(main_audit(**vars(p.parse_args())),indent=2,sort_keys=True,allow_nan=False))
