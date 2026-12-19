"""Read-only, exact-revision join of semantic comparator arcs to typed MP0 keys.

All authored changes are laboratory metadata. Neither source nor MP0 is written,
and no permission is encoded in Siemens fields. No real-world route is emitted.
"""
import argparse
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
from importlib.util import spec_from_file_location,module_from_spec
import json
from pathlib import Path
import re
import subprocess
import sys

BASE = "bb77e78e59eed93179345b1d4cd2a11f5c69a387"
TREE = Path("research/omega-native-open-blocker-001")
PREV = TREE / "omega_absolute_008"
READER = TREE / "map_factory_002/osm_metric_readback.py"
COMPARE = PREV / "navigation/civil_route_mf008.py"
CAPS = {"dnipro","kryvyi-rih","kharkiv-pisochyn","between-cities"}
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
ROWS = re.compile(r"private/rows-\d{3}\.json\Z")
METRIC = "METRIC-WITNESS.json"
MP0 = "resource/MP0.NON_DRIVABLE.mp0lab"


def need(ok,why):
    if not ok:
        raise ValueError(why)


def href(b):
    return sha256(b).hexdigest()


def encode(x):
    return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()


def strict(b):
    def pairs(kvs):
        d=dict(kvs)
        need(len(d)==len(kvs),"duplicate JSON key")
        return d
    return json.loads(b,object_pairs_hook=pairs,
                      parse_constant=lambda s: need(False,"nonfinite JSON constant "+s))


def read(path,cap,key=None):
    need(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= cap,
         "missing or oversized regular file")
    with path.open("rb") as f:
        b=f.read(cap+1)
    need(0 < len(b) <= cap,"file grew beyond cap")
    if key is not None:
        need(type(key) is str and DIGEST.fullmatch(key) and href(b)==key,"input fingerprint does not match")
    return b


def frozen(repo,rel,name=None):
    prev=subprocess.check_output(["git","-C",str(repo),"show",BASE+":"+rel.as_posix()])
    actual=(repo/rel).read_bytes()
    need(actual==prev,"changed predecessor source "+rel.name)
    if name is None:return actual
    spec=spec_from_file_location(name,repo/rel)
    mod=module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod)
    return mod


def capsule(repo,kind,folder):
    need(kind in CAPS and folder.name.endswith(".NON_DRIVABLE") and folder.is_dir()
         and not folder.is_symlink(),"wrong lab variant")
    expected=frozen(repo,PREV/"large-graph"/(kind+".CAPSULE.json"))
    observed=read(folder/"CAPSULE.json",64*1024,href(expected))
    raw=strict(observed)
    a=raw["artifacts"]
    paths={p.relative_to(folder).as_posix() for p in folder.rglob("*") if not p.is_dir()}
    need(paths == {"CAPSULE.json",*a} and all(not p.is_symlink() for p in folder.rglob("*")),
         "unexpected capsule member or symlink")
    need(all(p in {MP0,METRIC} or ROWS.fullmatch(p) for p in a),"unknown capsule member")
    def part(k):
        meta=a[k]
        d=read(folder/k,20*2**20,meta["sha256"])
        need(len(d)==meta["bytes"],"capsule member length differs")
        return d
    mp0=part(MP0)
    receipt=strict(part(METRIC))
    need("records" not in receipt,"unexpected unsegmented records")
    receipt["records"]=[]
    shards=sorted(set(a)-{MP0,METRIC})
    need(shards==[f"private/rows-{i:03d}.json" for i in range(len(shards))],
         "unexpected witness shards")
    for s in shards:
        receipt["records"].extend(strict(part(s)))
    need(receipt["record_count"] == len(receipt["records"]),"wrong physical count")
    return mp0,receipt,raw["proof"]["physical"],href(observed)


def check_source(old,sem):
    need(not old.relations and old.ways == sem.ways and set(old.nodes)==set(sem.nodes),
         "semantic source changed geometry universe or way semantics")
    for i,(xy,tags) in old.nodes.items():
        new,p=sem.nodes[i]
        need(new==xy and all(p.get(k)==v for k,v in tags.items()),
             "semantic source changed a coordinate or existing node tag")


def original_relations(sem, source, pbf_pin):
    """Independent second read of constrained PBF APIs, no derived route."""
    import osmium
    from importlib.metadata import version
    from hashlib import file_digest
    need(version("osmium")=="4.2.0","unexpected PyOsmium release")
    with source.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==pbf_pin,"source PBF differs")
    N,W,R=osmium.osm.NODE,osmium.osm.WAY,osmium.osm.RELATION
    def matches(mask, expected, projection):
        found=set()
        for obj in osmium.FileProcessor(source,mask).with_filter(osmium.filter.IdFilter(expected)):
            need(obj.id in expected and obj.id not in found and projection(obj)==expected[obj.id],
                 "independent selected PBF entity mismatch")
            found.add(obj.id)
        need(found==set(expected),"independent selected PBF entity coverage differs")
    matches(N,sem.nodes,lambda o:((o.location.y,o.location.x),dict(o.tags)))
    matches(W,sem.ways,lambda o:(tuple(x.ref for x in o.nodes),dict(o.tags)))
    seen=set()
    def members(o):
        return tuple(({"n":"node","w":"way","r":"relation"}[m.type],m.ref,m.role) for m in o.members)
    for r in osmium.FileProcessor(source,R):
        v=dict(r.tags)
        if not (v.get("type","").startswith("restriction") or any(k.startswith("restriction") for k in v)):
            continue
        m=members(r)
        touched=any((k=="node" and i in sem.nodes) or (k=="way" and i in sem.ways) for k,i,_ in m)
        # If semantic extraction additionally retains a nested relation, verify
        # it rather than discarding it. The guarantee is direct-incident only.
        if touched or r.id in sem.relations:
            need(r.id not in seen and sem.relations.get(r.id)==(m,v),
                 "independent PBF turn membership or coverage differs")
            seen.add(r.id)
    need(seen==set(sem.relations),"additional or missing PBF restriction")
    return {"matched_exact_node_tags":len(sem.nodes),"matched_exact_way_tags_and_ordered_nodes":len(sem.ways),
            "matched_restriction_tags_and_ordered_members":len(seen),"direct_incidence_minimum_verified":True,
            "road_access_today_verified":False}


def orient(row, sem):
    way,pos=row["way"],row["way_segment"]
    nodes=sem.ways[way][0]
    need(type(pos) is int and 0<=pos<len(nodes)-1,"unknown segment identity")
    u,v=nodes[pos:pos+2]
    need(sorted((u,v))==list(row["source_nodes"]),"source endpoint IDs differ")
    def raw(i):
        a,b=sem.nodes[i][0]
        return (round(Decimal(b)/100),round(Decimal(a)/100))
    observed=tuple(tuple(p) for p in row["xy"]); a,b=raw(u),raw(v)
    need(a!=b and observed in ((a,b),(b,a)),"changed or coincident physical endpoints")
    p,e=row["parcel"],row["s5"]
    need(type(p) is int and 0<=p<128 and type(e) is int and 0<=e<4096,"physical key not in this profile")
    return (way,pos),(p,e),1 if observed==(a,b) else -1,(u,v)


def bind(comp, src, rows):
    graph=comp.compile_graph(src)
    records=defaultdict(list)
    physical=set()
    for row in rows:
        sid,key,sign,end=orient(row,src)
        need(key not in physical,"duplicate typed S5 key")
        physical.add(key)
        records[sid].append((key,sign,end))
    links={}
    digest=sha256();counts=Counter()
    for arc in sorted(a for outgoing in graph.outgoing.values() for a in outgoing):
        matches=records.get((arc.way,arc.offset),())
        if not matches:
            counts["eligible_but_absent_from_geometry_profile"]+=1
            continue
        parts=[]
        for (p,i),sign,(u,v) in sorted(matches):
            need((u,v) == ((arc.source,arc.target) if arc.direction==1 else (arc.target,arc.source)),
                 "comparator endpoint identity mismatch")
            parts.append([p,i,(0 if sign==arc.direction else 1)])
        need(1<=len(parts)<=2,"ambiguous physical multiplicity")
        links[arc]=parts
        counts["mapped_eligible_directed_occurrences"]+=1
        counts["mapped_directed_physical_copies"]+=len(parts)
        digest.update(encode([[arc.way,arc.offset,arc.direction],parts])+b"\n")
    turn_hash=sha256()
    for label,entries in (("no",graph.blocked),("only",graph.only)):
        for a,to in sorted(entries.items()):
            counts[f"{label}_incoming_reference_rules"]+=1
            if a not in links:
                counts[f"{label}_incoming_unmapped"]+=1
                continue
            allowed=sorted(b for b in to if b in links)
            counts[f"{label}_mapped_pairs"]+=len(allowed)
            counts[f"{label}_suppressed_unmapped_targets"]+=len(to)-len(allowed)
            if label=="only" and not allowed:
                counts["only_mapped_incoming_with_no_eligible_exit"]+=1
            # Semantic association only: doesn't derive turn bits or demand
            # that a pair of S5 records itself prove a turn.
            turn_hash.update(encode([label,links[a],[links[b] for b in allowed]])+b"\n")
    need(counts["mapped_eligible_directed_occurrences"]+counts["eligible_but_absent_from_geometry_profile"]==
         graph.census["comparator_arcs"],"eligible arc conservation differs")
    return {"coverage":dict(counts),"comparator":graph.census,"graph_physical_rows_examined":len(physical),
            "binding_sha256":digest.hexdigest(),"transition_binding_sha256":turn_hash.hexdigest(),
            "physical_orientation_is_end0_or_end1_not_implicit_osm_way_order":True}


def run(repo,kind,road_xml,full_xml,full_sha256,capsule_dir,pbf):
    need(subprocess.check_output(["git","-C",str(repo),"rev-parse","HEAD"],text=True).strip()==BASE,
         "expected exact OMEGA 008")
    comp=frozen(repo,COMPARE,"omega009_frozen_comparator")
    mp0,witness,pinned_report,identity=capsule(repo,kind,capsule_dir)
    road_pin=witness["source_sha256"]
    road=read(road_xml,40*2**20,road_pin)
    # Bound peak memory: structural reader completes before loading two XML graphs.
    report=frozen(repo,READER,"omega009_frozen_mp0_readback").verify(road,mp0,witness)
    need(report==pinned_report,"independent MP0 readback differs from 008")
    del road,mp0
    source=comp.load_osm(road_xml,road_pin)
    sem=comp.load_osm(full_xml,full_sha256)
    check_source(source,sem)
    del source
    original=original_relations(sem,pbf,"f2f0c87351f550609dce2a6650121c912fd4cdcf798a02aeb74b97b783244b9c")
    result=bind(comp,sem,witness["records"])
    return {"schema":"omega-009-semantic-s5-readonly-binding-v1","base_commit":BASE,"lab_profile":kind,
            "original_PBF_verification":original,"semantic_xml_sha256":sem.pin,"road_xml_sha256":road_pin,
            "physical_MP0_sha256":report["mp0_sha256"],"physical_CAPSULE_sha256":identity,
            "physical_geometry_readback":report,"semantic_binding":result,"siemens_semantics_encoded":False,
            "native_route_claimed":False,"host_real_route_computed":False,"route_coverage_approved":False,
            "release":"BLOCKER 001 / NO_GO"}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kind',choices=sorted(CAPS),required=True)
    for n in ('repo','road-xml','full-xml','capsule-dir','pbf'):
        p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--full-sha256',required=True)
    try:
        print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
    except (ValueError,KeyError,OSError,TypeError,subprocess.CalledProcessError) as e:
        p.exit(2,'BLOCKED: '+str(e)+'\n')
