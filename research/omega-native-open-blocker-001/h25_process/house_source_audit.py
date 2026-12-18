"""Aggregate H25 evidence on hash-pinned H23 data without emitting addresses or routes."""
import argparse
import collections as C
import json
import pathlib
import struct
import sys

from house_geometry import Edge, choose_geographic, silhouette_result, access_track, UNSIGNED_DECIMAL

OFFICIAL_CROSSCHECK = {
    # Indexed electoral record, not a present-day vehicle-access source or coordinate dataset.
    (0, "КОСМІЧНА", "23"): "CEC historic exact decimal control",
    (0, "КОСМІЧНА", "23а"): "CEC historic distinct suffixed control",
}
ENTRANCE = {"yes", "main", "home", "staircase", "garage"}
POI_ROLE = frozenset(("amenity", "shop", "craft", "leisure", "office", "tourism"))

def audit(origin, inputs):
    sys.path.insert(0, str(origin))
    from house_topology import PINS, need, canonical, file_sha, sha, parse, CITY, read_polygons, name_policy
    from shapely.geometry import Point, Polygon, LineString

    for key in ("source", "mp0", "rd", "crosswalk"):
        need(file_sha(inputs[key]) == PINS[key], "incorrect " + key + " pin")
    side = json.loads(inputs["rd_sidecar"].read_bytes())
    typed = json.loads(inputs["typed"].read_bytes())
    need(sha(canonical(side)) == PINS["rd_sidecar"] and sha(canonical(typed)) == PINS["typed"],
         "incorrect sidecar pin")
    need(typed["graph_sha256"] == side["pins"]["mp0_sha256"] == PINS["mp0"], "wrong graph revision")
    polys = read_polygons([inputs["kh"].read_bytes(), inputs["piso"].read_bytes()])
    cross = json.loads(inputs["crosswalk"].read_bytes())
    need(cross["summary"]["source_sha256"] == PINS["source"] and
         cross["summary"]["mp0_sha256"] == PINS["mp0"], "wrong crosswalk scope")
    occurrences = C.defaultdict(set)
    for w,o,a,b,*_ in cross["records"]: occurrences[w].add((o,a,b))
    points, tags, ways, houses, _ = parse(inputs["source"], occurrences)
    raw = inputs["rd"].read_bytes()
    kind, count, end = struct.unpack_from("<HII", raw, 84)
    need(kind == 4 and end == len(raw) == 94 + 60*count, "wrong RD framing")
    rdmap = {(r[0],r[-1].rstrip(b"\0")):i for i,r in enumerate(struct.iter_unpack("<IIiiii36s",raw[94:]))}
    need(len(rdmap) == count, "non-unique RD names")
    typed_records = {tuple(tuple(p) for p in refs):(ident,c,r) for ident,(c,r,refs) in typed["records"].items()}
    need(len(typed_records) == len(typed["records"]), "repeated physical assignment")
    by_rd = C.defaultdict(list)
    literals = C.defaultdict(set)
    incid = C.defaultdict(list)
    logical = set()
    for w,v,o,a,b,c,r,copies in side["records"]:
        version, ns, waytags = ways[w]
        need(version == v and ns[o:o+2] == (a,b), "directed occurrence is stale")
        literal = name_policy(waytags.get("name",""))
        need(literal is not None and rdmap.get((c,literal[1])) == r, "wrong city/RD")
        physical = tuple(sorted(("S5_EDGE",*p) for p in copies))
        ident, tc, tr = typed_records[physical]
        need((c,r) == (tc,tr) and ident not in logical, "wrong S5 association")
        logical.add(ident)
        if points[a] == points[b]:
            continue
        # H23 assigns each S5 to a directed OSM occurrence. Each occurrence is
        # a consecutive node pair; a whole OSM way is retained separately below.
        e = Edge((w,o),(points[a],points[b]),physical)
        by_rd[(c,r)].append(e)
        literals[(c,r)].add(literal[0])
        incid[(c,r,a)].append(e.key)
        incid[(c,r,b)].append(e.key)
    need(len(logical) == len(typed_records), "physical associations left out")
    driveway, service = C.defaultdict(list),C.defaultdict(list)
    for w,(_,ns,waytags) in ways.items():
        if waytags.get("highway") != "service" or len(ns) < 2:
            continue
        if not all((j,a,b) in occurrences[w] for j,(a,b) in enumerate(zip(ns,ns[1:]))):
            continue
        for a,b in zip(ns,ns[1:]):
            service[a].append((b,w,1))
            service[b].append((a,w,-1))
            if waytags.get("service") == "driveway":
                driveway[a].append((b,w,1))
                driveway[b].append((a,w,-1))

    def explicit_approach(drive, ent, c, r, pk):
        out = set()
        for e in ent:
            if e not in drive:
                continue
            # Full graph topology first. Reject same contact to a different
            # occurrence rather than inferring geometry from a street name.
            queue = C.deque([(e,())]); seen = {e}
            contacts = []
            while queue:
                n,path = queue.popleft()
                if (c,r,n) in incid:
                    contacts.append((n,path))
                for b,w,d in sorted(drive[n]):
                    if b not in seen and polys[c].covers(LineString([points[n],points[b]])):
                        seen.add(b)
                        queue.append((b,path+((n,b,w,d),)))
            possibilities = {k for n,_ in contacts for k in incid[(c,r,n)]}
            if len(possibilities) != 1:
                out.add("ambiguous_mouth" if possibilities else "no_same_rd_mouth")
                continue
            if pk not in possibilities:
                out.add("geometry_and_topology_disagree" if pk is not None else "topology_only")
                continue
            for _, path in contacts:
                # A single discovered path does not prove its uniqueness.
                # Inspect every applicable original tag along the witness.
                node_barrier = any("barrier" in tags.get(node,{}) or
                    any(key not in ("entrance",) for key in tags.get(node,{}))
                    for a,b,_,_ in path for node in (a,b))
                out.add("barrier_or_node_access_tag" if node_barrier else access_track(
                    [ways[w][2] for _,_,w,_ in path],[d for _,_,_,d in path]))
        return "no_mapped_connected_path" if not out else sorted(out)[0] if len(out)==1 else "conflicting_mapped_paths"

    counts = {k:C.Counter() for k in CITY}
    keys = C.defaultdict(list)
    mapped = []
    for kind, ref, ht, refs in houses:
        if kind=="node":
            g=Point(points[ref]); ns=(ref,)
        elif kind=="way" and len(refs)>=2 and all(n in points for n in refs):
            xy = [points[n] for n in refs]
            g=Polygon(xy) if len(refs)>=4 and refs[0]==refs[-1] else LineString(xy)
            ns=tuple(dict.fromkeys(refs))
        else:
            continue
        if not g.is_valid or g.is_empty:
            continue
        owners=[c for c, p in enumerate(polys) if p.covers(g)]
        label=ht.get("addr:housenumber","").strip()
        street=name_policy(ht.get("addr:street",""))
        if len(owners)!=1 or not street or not label:
            continue
        c=owners[0]; r=rdmap.get((c,street[1]))
        if r is None or literals[(c,r)] != {street[0]}:
            continue
        row=(c,r,label,street[0],kind,ref,g,ns,ht)
        keys[(c,r,label)].append(row)
        mapped.append(row)
    site = {}
    for key,rows in keys.items():
        if len(rows) == 1:
            site[key] = ((rows[0][4],rows[0][5]),"unique_osm_object")
            continue
        buildings=[x for x in rows if x[4]=="way" and x[6].geom_type=="Polygon" and
            x[8].get("building","") not in ("","no")]
        if len(buildings) != 1:
            continue
        house=buildings[0]
        others=[x for x in rows if x is not house]
        if all(x[4]=="node" and bool(POI_ROLE.intersection(x[8])) and "entrance" not in x[8] and
                house[6].covers(x[6]) for x in others):
            site[key] = ((house[4],house[5]),"one_building_with_contained_same_label_poi")
    external = C.defaultdict(C.Counter)
    chainages = C.defaultdict(list)
    for c,r,label,lit,kind,ref,g,ns,ht in mapped:
        cv=counts[CITY[c]]
        plain = UNSIGNED_DECIMAL.fullmatch(label) is not None
        cv["matched_address_objects"] += 1
        cv["plain_decimal_objects" if plain else "non_decimal_objects"] += 1
        key=c,r,label
        if len(keys[key]) != 1:
            cv["same_address_multiple_source_objects"] += 1
        owner, site_decision=site.get(key,(None,"unresolved_same_label_source_objects"))
        is_primary=owner==(kind,ref)
        if is_primary:
            cv["site:"+site_decision] += 1
        edges=by_rd[(c,r)]
        xy = tuple(g.representative_point().coords[0])
        geometric, p = choose_geographic(xy, edges)
        cv["representative:"+geometric] += 1
        ent = tuple(n for n in ns if tags.get(n,{}).get("entrance") in ENTRANCE)
        points_projected=[choose_geographic(points[n],edges) for n in ent]
        status="no_tagged_entrance"
        if points_projected:
            status="has_tagged_entrance"
            projected=[(e,q) for e,q in points_projected if q is not None]
            if p is not None:
                if len(projected) != len(ent):
                    status="entrance_unresolved"
                elif any(q.edge.key!=p.edge.key or q.signed_lateral*p.signed_lateral<=0 for _,q in projected):
                    status="representative_entrance_disagree"
                else:
                    status="representative_entrances_agree"
        cv["entrance:"+status] += 1
        silhouette="not_polygon_or_no_representative_candidate"
        if kind=="way" and g.geom_type=="Polygon" and p is not None:
            silhouette=silhouette_result(p,[choose_geographic(points[n],edges)[1] for n in ns])
        cv["footprint:"+silhouette] += 1
        pk=p.edge.key if p is not None else None
        astatus=explicit_approach(driveway,ent,c,r,pk)
        service_status=explicit_approach(service,ent,c,r,pk)
        cv["driveway_approach:"+astatus] += 1
        cv["all_service_approach:"+service_status] += 1
        if astatus!=service_status:
            cv["including_other_service_ways_changes_topology"] += 1
        if p is not None and plain and is_primary:
            cv["decimal_one_site_geometry_candidate"] += 1
            if silhouette=="silhouette_agrees" and status=="representative_entrances_agree":
                cv["strict_geometry_candidate"] += 1
            w, ordinal=p.edge.key
            # Derived independent way chainage for split/sequential-source controls:
            # mapped road geometry remains distinct from the S5 stored offset.
            ns_way=ways[w][1]
            prefix=0.0
            from house_geometry import geographic_to_local
            from math import hypot
            for a,b in zip(ns_way[:ordinal],ns_way[1:ordinal+1]):
                prefix+=hypot(*geographic_to_local(points[a],points[b]))
            chainages[(c,r,w,1 if p.signed_lateral>0 else -1)].append((prefix+p.along,int(label)))
        external_source=OFFICIAL_CROSSCHECK.get((c,lit,label.casefold()))
        if external_source:
            row=external[external_source]
            row["explicit_historical_address_confirmation_objects"]+=1
            row["geometry:"+geometric]+=1
            row["footprint:"+silhouette]+=1
            row["entrance:"+status]+=1
            row["driveway_approach:"+astatus]+=1
            row["all_service_approach:"+service_status]+=1
            if is_primary:
                row["site:"+site_decision]+=1
                row["site_geometry:"+geometric]+=1
                row["site_entrance:"+status]+=1
                row["site_driveway_approach:"+astatus]+=1
                row["site_all_service_approach:"+service_status]+=1
            if p is not None:
                # This discloses no position, identifier, or access permission.
                row["separated_geometry_candidate_objects"]+=1
    for (c,_,_,_),seq in sorted(chainages.items()):
        if len(seq)<2:continue
        cv=counts[CITY[c]]
        go=[b[1]-a[1] for a,b in zip(sorted(seq),sorted(seq)[1:])]
        cv["screened_same_way_side_multiple_plain_labels"] += 1
        if any(d>0 for d in go) and any(d<0 for d in go):
            cv["screened_same_way_side_apparent_nonmonotone_labels"] += 1
    return dict(release="NO_GO",pins=PINS,
        geometry="absolute positions and sides relative to the OSM directed occurrence only",
        city_stats={k:dict(sorted(v.items())) for k,v in counts.items()},
        independent_historical_address_recheck={k:dict(sorted(v.items())) for k,v in sorted(external.items())},
        native_address_records_emitted=0, confirmed_automobile_access=0,
        failure="no established physical side or S8/S9 quantization for a legal graph arrival; no range inference")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--h24", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent/"h24_process")
    for n in ("source","mp0","rd","crosswalk","rd_sidecar","typed","kh","piso"):
        p.add_argument(n,type=pathlib.Path)
    args=vars(p.parse_args())
    origin=args.pop("h24")
    print(json.dumps(audit(origin,args),sort_keys=True,indent=2))
