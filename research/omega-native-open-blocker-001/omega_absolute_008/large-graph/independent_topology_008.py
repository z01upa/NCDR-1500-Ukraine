"""Independent census of source occurrences, rejected classes, and recovered topology."""
from collections import Counter, defaultdict
from decimal import Decimal, ROUND_HALF_EVEN
from io import BytesIO
from xml.etree.ElementTree import iterparse

CLASSES = frozenset((
    "motorway", "trunk", "primary", "secondary", "tertiary",
    "residential", "living_street", "unclassified", "service", "road",
    "motorway_link", "trunk_link", "primary_link", "secondary_link", "tertiary_link",
))


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def source(raw):
    """Keep only normalized high-level source data, no full XML tree."""
    need(raw.startswith(b"<?xml") and b"\0" not in raw and b"<!ENTITY" not in raw.upper()
         and b"<!DOCTYPE" not in raw.upper(), "unsafe topology source")
    events=iterparse(BytesIO(raw), events=("start","end"))
    _,parent=next(events)
    need(parent.tag=="osm","not OSM source")
    depth=1
    nodes={}; ways={}; bbox=[]
    for event,el in events:
        if event=="start":
            depth+=1
            continue
        if depth==2:
            if el.tag=="node":
                key=int(el.attrib["id"])
                need(key not in nodes,"duplicate source node")
                xy=tuple(Decimal(el.attrib[k])*10_000_000 for k in ("lon","lat"))
                need(all(d.is_finite() and d==int(d) for d in xy) and
                     -1_800_000_000<=xy[0]<=1_800_000_000 and -900_000_000<=xy[1]<=900_000_000,
                     "bad source lattice")
                nodes[key]=tuple(map(int,xy))
            elif el.tag=="way":
                key=int(el.attrib["id"])
                need(key not in ways,"duplicate source way")
                tags={t.attrib["k"]:t.attrib["v"] for t in el.findall("tag")}
                ways[key]=(tuple(int(r.attrib["ref"]) for r in el.findall("nd")),
                           tags.get("highway"),tags.get("area"),tags.get("oneway"))
            elif el.tag=="bounds":
                bbox.append([int(Decimal(el.attrib[k])*10_000_000)
                             for k in ("minlon","minlat","maxlon","maxlat")])
            else:
                raise ValueError("unsupported large topology dataset element: "+el.tag)
            parent.remove(el)
        depth-=1
    return nodes,ways,bbox


def components(edges):
    parent={}
    size={}
    def root(k):
        while parent[k]!=k:
            parent[k]=parent[parent[k]]
            k=parent[k]
        return k
    for a,b in edges:
        for n in (a,b):
            if n not in parent:
                parent[n]=n;size[n]=1
        ra,rb=root(a),root(b)
        if ra!=rb:
            if size[rb]>size[ra]:
                ra,rb=rb,ra
            parent[rb]=ra
            size[ra]+=size.pop(rb)
    return sorted(size.values(),reverse=True)


def audit(raw,bbox,witness):
    nodes,ways,advertised=source(raw)
    need(advertised == [bbox], "bbox differs from exact OSM source declaration")
    w,s,e,n=bbox
    def contains(q):
        x,y=nodes[q]
        return w<=x<=e and s<=y<=n
    eligible={}
    dropped=Counter()
    ignored=Counter()
    boundary=set()
    counted=0
    numbered=Counter()
    for key,(refs,highway,area,oneway) in ways.items():
        if highway not in CLASSES or area=="yes":
            ignored["area" if area=="yes" else "unsupported_highway"]+=1
            continue
        need(len(refs)>=2 and all(i in nodes for i in refs),"incomplete source way")
        for i,(a,b) in enumerate(zip(refs,refs[1:])):
            counted+=1
            if not (contains(a) and contains(b)):
                dropped["outside_bbox"]+=1
                if contains(a)!=contains(b):
                    boundary.add(a if contains(a) else b)
                continue
            if a==b:
                dropped["self_loop"]+=1
                continue
            numbered["oneway_yes_no_reverse" if oneway in ("yes","no","-1") else "oneway_other_or_unstated"]+=1
            eligible[key,i]=tuple(sorted((a,b)))
    degrees=Counter(p for ab in eligible.values() for p in ab)
    lattice={k:tuple(int((Decimal(q)/100).to_integral_value(rounding=ROUND_HALF_EVEN))
                     for q in nodes[k]) for k in degrees}
    place=Counter(lattice.values())
    pair_count=Counter(eligible.values())
    kept={}
    for key,(a,b) in eligible.items():
        if pair_count[a,b]>1:
            dropped["parallel"]+=1
        elif place[lattice[a]]>1 or place[lattice[b]]>1:
            dropped["ambiguous_quantization"]+=1
        elif degrees[a]>7 or degrees[b]>7:
            dropped["degree_above_7"]+=1
        else:
            kept[key]=a,b
    witnessed=defaultdict(list)
    for rec in witness["records"]:
        key=rec["way"],rec["way_segment"]
        need(key in kept and tuple(rec["source_nodes"])==kept[key],"unexpected source occurrence or identity")
        witnessed[key].append(rec)
    need(kept.keys()==witnessed.keys(),"source occurrence silently omitted")
    need(dropped==Counter(witness["excluded_source_incidence"]) and sum(dropped.values())+len(kept)==counted,
         "writer/source exclusion census differs")
    post=Counter(p for ab in kept.values() for p in ab)
    comp=components(kept.values())
    original=components(eligible.values())
    sourced_ends={u for u,d in post.items() if d==1}
    quarantine_ends={u for u in sourced_ends if degrees[u]>1}
    clip_ends=boundary&sourced_ends
    cross_cut=sum(len(rows)==2 for rows in witnessed.values())
    return dict(
        nodes=len(nodes), ways=len(ways), ignored_ways=dict(sorted(ignored.items())),
        enumerated_supported_way_occurrences=counted,excluded=dict(sorted(dropped.items())),
        logical_edges=len(kept),physical_s5=sum(map(len,witnessed.values())),reciprocal_pairs=cross_cut,
        vertices=len(post),component_count=len(comp),largest_component_vertices=comp[0] if comp else 0,
        largest_ten_components=comp[:10], before_quarantine_component_count=len(original),
        eligible_vertices_before_quarantine=len(degrees), vertices_lost_in_quarantine=len(degrees.keys()-post.keys()),
        degree_histogram={str(k):v for k,v in sorted(Counter(post.values()).items())},
        output_degree1_vertices=len(sourced_ends),degree1_at_boundary_incidence=len(clip_ends),
        degree1_created_by_local_quarantine=len(quarantine_ends),
        degree1_boundary_and_quarantine_overlap=len(clip_ends&quarantine_ends),
        candidate_occurrences_road_direction_tags=dict(sorted(numbered.items())),
        scope="undirected straight physical incidence only; no municipal, access, restrictions, address or route claims",
    )
