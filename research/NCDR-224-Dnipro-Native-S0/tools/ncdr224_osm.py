#!/usr/bin/env python3
"""Conservative deterministic OSM road subset; no legal, current-access or OEM claim."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.ncdr220_spatial_probe import quantize

PIN = "0be7903302d8a82037d446d928f781ad3bb39829f9e1764d940d11e76e17b61c"
CLASSES = set("motorway motorway_link trunk trunk_link primary primary_link secondary secondary_link tertiary tertiary_link unclassified residential living_street service".split())
ACCESS = ("motorcar", "motor_vehicle", "vehicle", "access")
ALLOW = {"yes", "designated", "permissive"}

def tags(element):
    return {t.attrib["k"]: t.attrib["v"] for t in element.findall("tag")}

def access_class(t, direction=""):
    for k in ACCESS:
        for key in ([k+":"+direction, k] if direction else [k]):
            if key in t:
                return "TAG_PERMITS" if t[key] in ALLOW else "TAG_DENIES"
    return "UNKNOWN_ACCESS"

def access(t, direction=""):
    return access_class(t,direction)!="TAG_DENIES"

def special(t):
    return (any(":conditional" in k for k in t)
            or any(k in t for k in ("maxheight","maxwidth","maxweight","maxlength",
                                     "maxaxleload","winter_road","ice_road","ford")))

def directions(t):
    value = next((t[k] for k in ("oneway:motorcar","oneway:motor_vehicle","oneway:vehicle","oneway") if k in t), None)
    if value is None:
        value = "yes" if t.get("junction") in {"roundabout", "circular"} or t.get("highway")=="motorway" else "no"
    return {"yes":("forward",),"1":("forward",),"true":("forward",),
            "-1":("backward",),"no":("forward","backward"),
            "0":("forward","backward"),"false":("forward","backward")}.get(value, ())

def build(raw):
    root=ET.fromstring(raw)
    nodes={int(n.attrib["id"]):(float(n.attrib["lon"]),float(n.attrib["lat"]),tags(n)) for n in root.findall("node")}
    ways={int(w.attrib["id"]):w for w in root.findall("way")}
    banned=defaultdict(list)
    relation_ids=[]; relation_records=[]
    for rel in root.findall("relation"):
        t=tags(rel)
        if not t.get("type","").startswith("restriction"):
            continue
        rid=int(rel.attrib["id"])
        relation_ids.append(rid)
        relation_records.append({"id":rid,"tags":t,"members":[m.attrib for m in rel.findall("member")]})
        origins=[int(m.attrib["ref"]) for m in rel.findall("member") if m.attrib["type"]=="way" and m.attrib["role"]=="from"]
        if not origins:
            raise ValueError(f"restriction with no usable from way: {rid}")
        for i in origins:
            banned[i].append(rid)
    edges=[]; exclusions=[]; denied=[]; collapsed=[]; accepted_way=set()
    for wid,w in sorted(ways.items()):
        t=tags(w)
        if "highway" not in t:
            continue
        refs=[int(n.attrib["ref"]) for n in w.findall("nd")]
        reason = ("outside_driving_allowlist" if t["highway"] not in CLASSES else
                  "restriction_from_way_excluded" if wid in banned else
                  "special_or_conditional" if special(t) else
                  "unknown_oneway" if not directions(t) else None)
        if reason:
            exclusions.append({"way":wid,"reason":reason,"restriction_ids":sorted(banned[wid])})
            continue
        for idx,(a,b) in enumerate(zip(refs,refs[1:])):
            eid=f"{wid}:{idx}"
            if any(n not in nodes for n in (a,b)):
                raise ValueError(f"incomplete way {eid}")
            blocked=any(("barrier" in nodes[n][2] or special(nodes[n][2]) or not access(nodes[n][2])) for n in (a,b))
            if blocked:
                denied.append({"segment":eid,"reason":"restricted_or_ambiguous_node"}); continue
            available=[d for d in directions(t) if access(t,d)]
            if not available:
                denied.append({"segment":eid,"reason":"access_denied"}); continue
            if quantize(nodes[a][:2]) == quantize(nodes[b][:2]):
                collapsed.append(eid)
                continue
            accepted_way.add(wid)
            for d in available:
                x,y=(a,b) if d=="forward" else (b,a)
                edges.append({"segment":eid,"way":wid,"from":x,"to":y,"direction":d,"highway":t["highway"],"name":t.get("name"),"access_status":access_class(t,d)})
    used=sorted({e[k] for e in edges for k in ("from","to")})
    q=defaultdict(list)
    for n in used: q[tuple(quantize(nodes[n][:2]))].append(n)
    collisions=[{"coordinate":xy,"osm_nodes":v} for xy,v in sorted(q.items()) if len(v)>1]
    edge_count=len({e["segment"] for e in edges})
    count=Counter(e["direction"] for e in edges)
    audit={"collapsed_segments_excluded":collapsed,"distinct_coincident_retained_not_merged":collisions,
           "degrees_fixed_point":1e-5,"node_count":len(used),"segment_count":edge_count}
    graph={"schema":"ncdr224-osm-readonly-v1","source_sha256":sha256(raw).hexdigest(),
           "source":"https://api.openstreetmap.org/api/0.6/map?bbox=35.044,48.463,35.048,48.466",
           "attribution":"© OpenStreetMap contributors, ODbL, https://www.openstreetmap.org/copyright",
           "limitations":["OSM tags, not legal or contemporaneous road access",
           "Restrictive from-ways removed entirely; no navigation turn-state engine",
           "Complete ways may extend beyond the query rectangle; the snapshot is not a complete regional graph",
           "An absent access tag is a graph-policy default, not legal evidence; no OEM execution"],
           "restriction_relations":sorted(relation_ids),"restriction_records":sorted(relation_records,key=lambda x:x["id"]),
           "stats":{"nodes":len(used),"segments":edge_count,"arcs":len(edges),"ways":len(accepted_way),
                    "direction_counts":dict(count),"way_exclusion_counts":dict(Counter(x["reason"] for x in exclusions)),
                    "segment_exclusion_counts":dict(Counter(x["reason"] for x in denied))},
           "nodes":[{"id":n,"lon_lat":nodes[n][:2],"quantized_xy":quantize(nodes[n][:2])} for n in used],
           "arcs":edges,"excluded_ways":exclusions,"excluded_segments":denied}
    neighbors=defaultdict(set)
    for e in edges:
        neighbors[e["from"]].add(e["to"])
        neighbors[e["to"]].add(e["from"])
    pending=set(used); sizes=[]
    while pending:
        work=[pending.pop()];size=0
        while work:
            top=work.pop();size+=1
            for v in neighbors[top]&pending:
                pending.remove(v);work.append(v)
        sizes.append(size)
    graph["stats"]["weak_component_sizes"]=sorted(sizes,reverse=True)
    graph["stats"]["arc_access_status"]=dict(Counter(e["access_status"] for e in edges))
    return graph,audit

class PolicyTests(unittest.TestCase):
    def test_reverse(self):
        self.assertEqual(directions({"oneway":"-1"}),("backward",))
    def test_roundabout(self):
        self.assertEqual(directions({"junction":"roundabout"}),("forward",))
    def test_unknown(self):
        self.assertEqual(directions({"oneway":"reversible"}),())
    def test_access(self):
        self.assertFalse(access({"access":"yes","motorcar":"private"},"forward"))
        self.assertFalse(access({"motor_vehicle:backward":"no"},"backward"))
        self.assertTrue(access({"motor_vehicle:backward":"no"},"forward"))
    def test_conditional(self):
        self.assertTrue(special({"access:conditional":"no @ (Mo-Fr)"}))
    def test_pinned(self):
        raw=(Path(__file__).resolve().parents[1]/"evidence/ncdr220/dnipro.osm").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),PIN)
        g,a=build(raw)
        self.assertEqual((g,a),build(raw))
        self.assertTrue(g["arcs"])
        self.assertEqual(len(g["restriction_relations"]),3)
        self.assertTrue(all(e["way"] not in {x["way"] for x in g["excluded_ways"]} for e in g["arcs"]))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--osm",type=Path,default=Path("evidence/ncdr220/dnipro.osm"))
    p.add_argument("--out",type=Path,default=Path("evidence/ncdr224"))
    a=p.parse_args()
    if a.self_test:
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PolicyTests))
        raise SystemExit(0 if result.wasSuccessful() else 1)
    raw=a.osm.read_bytes()
    if sha256(raw).hexdigest()!=PIN:
        raise ValueError("snapshot differs from pinned NCDR-220 input")
    g,q=build(raw)
    a.out.mkdir(parents=True,exist_ok=True)
    for name,data in (("OSM_DRIVING_SUBGRAPH.json",g),("OSM_QUANTIZATION_AUDIT.json",q)):
        (a.out/name).write_text(json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(g["stats"],sort_keys=True))
    print(json.dumps(q,sort_keys=True))
if __name__=="__main__":
    main()
