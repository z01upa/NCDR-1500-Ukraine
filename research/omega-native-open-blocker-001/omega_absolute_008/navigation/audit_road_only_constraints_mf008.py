"""Compare a hash-pinned OMEGA 007 road-only extract to its originating public PBF.

Never declares completeness of legal access or route eligibility. PBF required locally.
"""
import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256, file_digest
from importlib.metadata import version
import json
from pathlib import Path

from civil_route_mf008 import BASE, compile_graph, load_osm, need, node_allowed

PBF = "f2f0c87351f550609dce2a6650121c912fd4cdcf798a02aeb74b97b783244b9c"
PYOSMIUM = "4.2.0"


def audit(xml, xml_sha256, pbf):
    import osmium

    need(version("osmium") == PYOSMIUM, "pin pyosmium to the replay version")
    src = load_osm(xml, xml_sha256)
    need(not src.relations, "expected old relation-stripped extract")
    need(src.nodes and src.ways, "empty road-only extract")
    with pbf.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest() == PBF,"wrong PBF source")
    original_nodes, original_relations = {}, {}
    differences, relation_scopes = Counter(), Counter()
    processor = osmium.FileProcessor(pbf,osmium.osm.NODE).with_filter(osmium.filter.IdFilter(src.nodes))
    for obj in processor:
        i = obj.id
        pos = (obj.location.y,obj.location.x)
        tags = dict(obj.tags)
        need(i not in original_nodes and pos == src.nodes[i][0],"node PBF lineage mismatch")
        original_nodes[i] = (pos, tags)
        if tags != src.nodes[i][1]:
            differences["node_metadata_differs"] += 1
        if "barrier" in tags and "barrier" not in src.nodes[i][1]:
            differences["dropped_barrier_tags"] += 1
        if not node_allowed(tags) and node_allowed(src.nodes[i][1]):
            differences["original_blocked_node_admitted_by_node_only_check"] += 1
    need(set(original_nodes) == set(src.nodes),"selected PBF node coverage incomplete")
    del processor

    matched = set()
    processor = osmium.FileProcessor(pbf,osmium.osm.WAY).with_filter(osmium.filter.IdFilter(src.ways))
    for obj in processor:
        i=obj.id
        need(i not in matched and i in src.ways,"duplicate or unexpected source way")
        need((tuple(n.ref for n in obj.nodes),dict(obj.tags))==src.ways[i],"way node/tag PBF lineage mismatch")
        matched.add(i)
    need(matched == set(src.ways),"selected PBF way coverage incomplete")
    del processor

    processor = osmium.FileProcessor(pbf,osmium.osm.RELATION)
    for obj in processor:
        typ=obj.tags.get("type","")
        if not (typ.startswith("restriction") or any(t.k.startswith("restriction") for t in obj.tags)):
            continue
        relation_scopes["national_PBF_restriction_relations_examined"] += 1
        members=tuple(({"w":"way","n":"node","r":"relation"}[u.type],u.ref,u.role) for u in obj.members)
        way_refs={ref for kind,ref,_ in members if kind=="way"}
        node_refs={ref for kind,ref,_ in members if kind=="node"}
        selected_way = bool(way_refs & src.ways.keys())
        selected_node = bool(node_refs & src.nodes.keys())
        nested = any(kind=="relation" for kind,_,_ in members)
        relation_scopes["nested_PBF_restrictions"] += nested
        if not (selected_way or selected_node):
            continue
        tags=dict(obj.tags)
        need(obj.id not in original_relations, "duplicate PBF restriction")
        original_relations[obj.id]=(members,tags)
        relation_scopes["selected_way_member"]+=selected_way
        relation_scopes["selected_node_member"]+=selected_node
        relation_scopes["all_direct_way_and_node_members_retained"]+=(
            not nested and way_refs <= src.ways.keys() and node_refs <= src.nodes.keys())
        relation_scopes["nested_member_intersects_extract"]+=nested
    del processor

    empty_unresolved = [i for i,(members,_) in original_relations.items()
                        if not any((k=="node" and r in src.nodes) or (k=="way" and r in src.ways) for k,r,_ in members)]
    need(not empty_unresolved,"cannot bind at least one affected restriction")
    # Dataclasses replace preserves every selected original way. The original XML stays read-only.
    before = compile_graph(src).census
    after = compile_graph(replace(src,nodes=original_nodes,relations=original_relations)).census
    need(after["pre_turn_directed_arcs"]<=before["pre_turn_directed_arcs"] and
         after["comparator_arcs"]<=before["comparator_arcs"],"restrictions unexpectedly added possible arcs")
    relation_manifest = sha256(json.dumps(original_relations,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return {"schema":"mf008-road-only-source-constraint-audit-v1","base_commit":BASE,
            "source_PBF_sha256":PBF,"input_road_only_xml_sha256":src.pin,"pyosmium":PYOSMIUM,
            "matched_PBF_nodes":len(original_nodes),"matched_PBF_ways":len(matched),
            "node_tag_census":dict(differences),"restriction_relation_census":dict(relation_scopes),
            "selected_restriction_relation_count":len(original_relations),
            "in_memory_relation_projection_sha256":relation_manifest,
            "comparator_arc_census_stripped":before,"comparator_arc_census_recovered":after,
            "scope":"original dated PBF direct node/way/restriction member comparison, no municipal boundary or road legality claim",
            "reviewed_live_access":False,"any_route_executed":False,"native_siemens_execution":False,
            "route_coverage_receipt_issued":False,"release":"BLOCKER 001 / NO_GO"}


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("xml",type=Path)
    p.add_argument("xml_sha256")
    p.add_argument("pbf",type=Path)
    print(json.dumps(audit(**vars(p.parse_args())),sort_keys=True,indent=2))
