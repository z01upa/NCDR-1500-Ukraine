#!/usr/bin/env python3
"""OMEGA 019 bounded OSM source model and authored NON_DRIVABLE road family.

The neutral model can describe ordinary OSM XML; only a reviewed, synthetic
source can proceed to the pinned held lab writer. There is no real routing or
OEM release pathway.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from xml.etree import ElementTree as ET

BASE18 = "d5d0c757b608987c272a46f439a170fe76117e85"
TREE = Path("research/omega-native-open-blocker-001/omega_absolute_018/road")
HOLD = "BLOCKER 001 / NO_GO"
KINDS = ("node", "way", "relation")
SYNTHETIC_GENERATOR = "OMEGA019 SYNTHETIC CONTROL NON_DRIVABLE"
PASSES = {"highway", "name", "source", "ref", "area"}
TERRACE = ("terrace", "switchback")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def canonical(x):
    return (json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                       allow_nan=False)+"\n").encode("ascii")


def digest(data):
    return sha256(data).hexdigest()


def load_pinned(base18):
    """Verify the exact public source at both Git object and worktree bytes."""
    root = Path(base18).resolve()
    cmd = ("git", "--no-replace-objects", "-C", str(root))
    verify = subprocess.check_output(cmd + ("rev-parse","HEAD"), text=True, timeout=12).strip()
    require(verify == BASE18, "require immutable OMEGA018 checkout")
    for name in ("osm_bridge_018", "mp0_container_018", "mp0_read_018"):
        relative = (TREE / (name + ".py")).as_posix()
        expected = subprocess.check_output(cmd + ("show", BASE18+":"+relative), timeout=12)
        p = root / relative
        require(not p.is_symlink() and p.read_bytes() == expected, "changed pinned OMEGA018 source: "+name)
        prior = sys.modules.get(name)
        if prior is not None:
            require(Path(prior.__file__).resolve() == p.resolve(), "mixed OMEGA018 Python modules")
    if str(root / TREE) not in sys.path:
        sys.path.insert(0, str(root / TREE))
    return importlib.import_module("osm_bridge_018"), importlib.import_module("mp0_container_018")


def incumbent(base18=None):
    if base18 is not None:
        return load_pinned(base18)
    # Import already-pinned helpers when the integration process shares them.
    # Standalone commands always take an explicit exact checkout.
    return importlib.import_module("osm_bridge_018"), importlib.import_module("mp0_container_018")


def neutral_osm(raw, *, base18=None):
    """Preserve ordered graph occurrences, object revisions/tags, and missing links.

    Identical rounded coordinates are observations, never edges. The neutral
    form intentionally lacks permission and physical parcel addresses.
    """
    b, _ = incumbent(base18)
    parsed = b.parse_osm(raw)
    groups = parsed["groups"]
    ordered = []
    edges, missing, policies = [], [], []
    same_xy = defaultdict(list)
    policy_escrow = {}
    for kind in KINDS:
        for identity, obj in sorted(groups[kind].items()):
            key = [kind, identity, obj["version"]]
            ordered.append(obj)
            if kind == "node":
                same_xy[tuple(obj["quantized_xy"])].append(key)
            if kind == "way":
                refs = obj["ordered_nodes"]
                if "highway" in obj["tags"]:
                    for pos, (a, z) in enumerate(zip(refs, refs[1:])):
                        verts = [groups["node"].get(n) for n in (a,z)]
                        edges.append(dict(id=[identity,obj["version"],pos],
                             endpoints=[[n, x["version"] if x else None]
                                        for n,x in zip((a,z),verts,strict=True)],
                             resolved=all(x is not None for x in verts)))
                for n, ref in enumerate(refs):
                    if ref not in groups["node"]:
                        missing.append(dict(owner=key,ordinal=n,target=["node",ref,""]))
            if kind == "relation":
                for n,(t,ref,role) in enumerate(obj["members"]):
                    if ref not in groups[t]:
                        missing.append(dict(owner=key,ordinal=n,target=[t,ref,role]))
            selected = b.policy(obj)
            unknown = sorted(set(obj["tags"]) - set(selected) - PASSES)
            if selected or unknown:
                policies.append(dict(owner=key,detected=sorted(selected),unclassified=unknown))
            if selected:
                policy_escrow[(kind,identity)] = selected
    model = dict(schema="omega019-typed-osm-evidence-v1", status=HOLD,
                 source_sha256=digest(raw), object_counts={k:len(g) for k,g in groups.items()},
                 object_sha256=parsed["source_objects_sha256"],objects=ordered,segments=edges,
                 obligations=policies, missing=missing,
                 coincident_xy=[dict(xy=xy,distinct_nodes=ids)
                                for xy,ids in sorted(same_xy.items()) if len(ids)>1],
                 driving_eligibility_proven=False, authored_profile_created=False,
                 attribution="© OpenStreetMap contributors, ODbL 1.0 for real OSM inputs")
    # The model is a plain JSON value, independent of internal dictionary keys.
    return json.loads(canonical(model)), parsed, policy_escrow


def project_region(raw, declaration, *, base18=None):
    """Build a held logical source from explicitly scoped & pinned fictional XML."""
    b, _ = incumbent(base18)
    evidence, parsed, escrow = neutral_osm(raw,base18=base18)
    # Restrict this writer to authored controls, never a production shortcut.
    require(ET.fromstring(raw).get("generator")==SYNTHETIC_GENERATOR,
            "not a declared OMEGA019 synthetic source")
    require(not evidence["missing"] and not any(x["unclassified"] for x in evidence["obligations"]),
            "unclassified semantics or dangling references: evidence only, no projection")
    source, ledger = b.reviewed_fictional(parsed,declaration)
    covered = {(r["original"]["type"],r["original"]["id"]):r for r in source["records"]}
    require(set(covered) == set(escrow) and len(covered) == len(source["records"]),
            "loss of escrowed source identity")
    index = {(x["type"],x["id"]):x for x in evidence["objects"]}
    for key,tags in escrow.items():
        record=covered[key]
        require(record["original"]["tags"]==tags and record["original"]["members"]==index[key]["members"],
                "lost policy tags or ordered members")
        r=record["original"]
        if any(t=="way" and role=="via" for t,_,role in r["members"]):
            require(record["kind"]=="hold" and record["binding"] is None,
                    "unsupported via-way history was projected")
    source_edges = {(r[5],r[6],r[7]):r for r in source["edges"]}
    source_nodes = {r[5]:r[0] for r in source["nodes"]}
    require(len(source_edges)==len(evidence["segments"]) and
            all(k["resolved"] and source_edges[tuple(k["id"])][1:3] ==
                [source_nodes[x[0]] for x in k["endpoints"]] for k in evidence["segments"]),
            "normalized OSM occurrence lost signed order or independent node identity")
    evidence["authored_profile_created"]=True
    evidence["logical_source_sha256"]=digest(canonical(source))
    evidence["ledger"]=ledger
    return evidence,source


def decimal_lattice(i):
    return ("-" if i<0 else "")+f"{abs(i)//100_000}.{abs(i)%100_000:05d}"


def typed_config(raw, nodes, ways, parcels, claims):
    return dict(schema="omega018-explicit-reviewed-fictional-osm-bridge-v1",
                fixture_author="FICTIONAL OMEGA018 CONTROL, NOT FOR DRIVING",
                source_sha256=digest(raw), nodes=nodes, ways=ways,
                parcels=parcels,address_claims=claims)


def make_region(parcels=3, variant="terrace", *, base18=None):
    """One parameterized authored family, 2-16 disjoint parcel boxes.

    Returns (OSM XML bytes, reviewed declaration, independent model,
    compatible Road017 logical source). Geometry has ground triangles,
    independent equal-XY over/underpass heads, and precise S8 approaches.
    """
    require(type(parcels) is int and 2 <= parcels <= 16 and variant in TERRACE,
            "supported authored family is 2..16 parcels, terrace/switchback")
    bands = {}
    nconf, wconf, ways, rels, claims = {}, {}, {}, {}, []
    obj = ET.Element("osm", version="0.6", generator=SYNTHETIC_GENERATOR)

    def node(i, x, y, z, part, **tags):
        a = ET.SubElement(obj, "node", id=str(i), version="3",
                          lon=decimal_lattice(x), lat=decimal_lattice(y))
        for k,v in sorted(tags.items()):
            ET.SubElement(a,"tag",k=k,v=v)
        nconf[str(i)] = [part,z]

    def way(i, aa, zz, stem, suffix, flags, **tags):
        ways[i] = [aa,zz,dict(name=stem+" "+suffix,highway=(
                   "service" if flags == [10,0] else "residential"),**tags)]
        wconf[str(i)] = dict(street_id=(stem+" "+suffix).replace(" ","_"),
                             name=stem,suffix=suffix,**{"class":flags})

    def relation(i, *members, restriction):
        rels[i] = members, restriction

    for j in range(parcels):
        p=f"P{j:02d}"
        bands[p]=1700+j
        x=2000+240*j
        n=100+10*j
        w=1001+100*j
        y=80 if variant=="terrace" else -80
        node(n,x,0,0,p)
        node(n+1,x+80,0,0,p)
        node(n+2,x+160,0,0,p)
        if j==1:
            node(n+3,x+95,y,0,p,barrier="gate",access="private")
        else:
            node(n+3,x+95,y,0,p)
        way(w,n,n+1,"LAB","APPROACH",[4,0])
        way(w+1,n+1,n+2,"LAB","DIRECT",[4,0])
        way(w+2,n+1,n+3,"LAB","ARC",[5,3])
        way(w+3,n+3,n+2,"LAB","RETURN",[7,1])
        if variant=="switchback":
            way(w+4,n,n+3,"LAB","ARC",[5,3])
        if j<parcels-1:
            tags = {"oneway":"yes"} if j==parcels-2 and variant=="terrace" else {}
            way(w+5,n+2,n+10,"LAB","LINK",[5,3],**tags)
        if j==0:
            relation(301,("way",w,"from"),("node",n+1,"via"),("way",w+1,"to"),
                     restriction="no_straight_on")
            relation(302,("way",w,"from"),("way",w+1,"via"),("way",w+5,"to"),
                     restriction="no_straight_on")
            # A three-edge grade-separated component co-locates one endpoint
            # with the ground-level junction without aliasing its identity.
            z=2 if variant=="terrace" else -2
            node(n+6,x+80,0,z,p)
            node(n+7,x+140,170,z,p)
            node(n+8,x+30,170,z,p)
            g={"bridge":"yes","layer":"2"} if z>0 else {"tunnel":"yes","layer":"-2"}
            way(w+6,n+6,n+7,"LAB","OVERLOOK",[10,0],**g)
            way(w+7,n+7,n+8,"LAB","CAP",[10,0])
            way(w+8,n+8,n+6,"LAB","GALLERY",[10,0])
            claims.append(dict(claim="START_DOOR",way=w,segment=0,side=0,
                               number=20,xy=[x+40,0],doorway_xy=[x+40,10]))
        if j==parcels-1:
            claims.append(dict(claim="END_DOOR",way=w+1,segment=0,side=0,
                               number=42,xy=[x+120,0],doorway_xy=[x+120,10]))
    for i,(a,z,tags) in sorted(ways.items()):
        e=ET.SubElement(obj,"way",id=str(i),version="4")
        for n in (a,z):
            ET.SubElement(e,"nd",ref=str(n))
        for k,v in sorted(tags.items()):
            ET.SubElement(e,"tag",k=k,v=v)
    for i,(members,restriction) in sorted(rels.items()):
        e=ET.SubElement(obj,"relation",id=str(i),version="2")
        for t,n,role in members:
            ET.SubElement(e,"member",type=t,ref=str(n),role=role)
        ET.SubElement(e,"tag",k="type",v="restriction")
        ET.SubElement(e,"tag",k="restriction",v=restriction)
    ET.indent(obj,space="  ")
    raw=ET.tostring(obj,encoding="utf-8",xml_declaration=True)+b"\n"
    decl=typed_config(raw,nconf,wconf,bands,claims)
    model,source=project_region(raw,decl,base18=base18)
    return raw,decl,model,source



def multisegment_control(*, base18=None):
    """An authored three-node OSM way: preserve both occurrences and hold direction."""
    raw,decl,_,_=make_region(3,"terrace",base18=base18)
    obj=ET.fromstring(raw)
    mid=ET.Element("node",id="114",version="3",lon=decimal_lattice(2360),lat="0.00000")
    obj.insert(0,mid)
    way=next(x for x in obj if x.tag=="way" and x.get("id")=="1102")
    way.insert(1,ET.Element("nd",ref="114"))
    ET.SubElement(way,"tag",k="oneway",v="yes")
    ET.indent(obj,space="  ")
    raw=ET.tostring(obj,encoding="utf-8",xml_declaration=True)+b"\n"
    decl["source_sha256"]=digest(raw)
    decl["nodes"]["114"]=["P01",0]
    model,source=project_region(raw,decl,base18=base18)
    return raw,decl,model,source


def witness_layout(road, neutral):
    """Compare exact wire-decoded S5/S7/S8 with the OSM neutral ledger."""
    source = road["source_declarations"]
    vertices={r[0]:r for r in source["nodes"]}
    edge={tuple(r[5:]):r for r in source["edges"]}
    key={r["s5_key"]:r for r in road["owners"]}
    require(len(key)==len(road["owners"]),"duplicate physical S5 owner")
    by_src=defaultdict(list)
    for k, row in key.items():
        by_src[tuple(row["source_occurrence"])].append(k)
    require(set(edge)==set(by_src),"physical S5 source occurrence coverage")
    mirrors={}
    named=0
    for row in neutral["segments"]:
        s=tuple(row["id"]); e=edge[s]
        a,z=vertices[e[1]],vertices[e[2]]
        expected_parts={a[1],z[1]}
        owners=[key[k] for k in by_src[s]]
        require(len(owners)==len(expected_parts) and {x["part"] for x in owners}==expected_parts and
                row["endpoints"]==[[a[5],a[6]],[z[5],z[6]]],
                "physical copy count/typed endpoint no longer witnessed")
        for r in owners:
            require([t["typed_xyz"] for t in r["ends"]]==[a[2:5],z[2:5]] and
                    [t["foreign"] for t in r["ends"]]==[a[1]!=r["part"],z[1]!=r["part"]] and
                    r["rd"]==source["street_by_edge"][e[0]], "decoded S5/S7 owner changed")
            named+=1
        if len(owners)==2:
            x,y=by_src[s]
            mirrors[x]=y
            mirrors[y]=x
    require(mirrors==road["peers"],"missing or mis-addressed physical reciprocal seam")
    head_by_node={r["node"]:(key,r) for key,r in road["heads"].items()}
    equal=[]
    nodes_by_id={r[5]:r[0] for r in source["nodes"]}
    for t in neutral["coincident_xy"]:
        ids=[nodes_by_id[n[1]] for n in t["distinct_nodes"]]
        heads=[head_by_node[n] for n in ids]
        require(len({k for k,_ in heads})==len({r["typed_xyz"][2] for _,r in heads})==len(heads),
                "same XY loses signed typed head")
        require(all(not {a["edge"] for a in x["arms"]}&{a["edge"] for a in y["arms"]}
                    for i,(_,x) in enumerate(heads) for _,y in heads[i+1:]),
                "different signed levels acquire an accidental shared local arm")
        equal.append(dict(xy=t["xy"], heads=[[k,r["node"],r["typed_xyz"][2]] for k,r in heads]))
    cov={(x["source"]["type"],x["source"]["id"],x["source"]["version"]):x for x in road["source_coverage"]}
    require(len(cov)==len(road["source_coverage"])==len(neutral["ledger"]),
            "independent readback erased a policy obligation")
    for r in neutral["ledger"]:
        orig=r["policy_record"]
        t=cov[tuple(orig[k] for k in ("type","id","version"))]
        require(t["source"]==orig and (r["outcome"]!="hold" or not t["status"].endswith("-projected")),
                "unqualified policy was lost or projected")
    expected={r["claim"]:r for r in source["address_claims"]}
    addresses={r["claim"]:r for r in road["addresses"]}
    require(set(addresses)==set(expected),"source S8 claim lost")
    for claim,r in addresses.items():
        require(all(r[k]==v for k,v in expected[claim].items()) and
                key[r["s5_key"]]["edge"]==r["edge"],"wrong exact S8 physical owner")
    semantic=dict(metrics=road["metrics"], named_by_source={tuple(row[5:]):source["street_by_edge"][row[0]]
                                                         for row in source["edges"]},
                  denied=sorted(road["denied"]),veto=sorted(road["veto"]),
                  held=[v["record_id"] for v in cov.values() if not v["status"].endswith("-projected")],
                  civic={k:{f:v for f,v in r.items() if f not in {"s5_key","ordinal","parcel"}}
                         for k,r in addresses.items()})
    return dict(layout=road["layout"],container_sha256=road["container_sha256"],
                edition_sha256=road["edition_sha256"], revision_sha256=road["revision_sha256"],
                catalog=list(road["catalog_order"]), logical=len(edge), physical=named,
                seams=len(mirrors)//2, exact_S8=len(addresses), independent_levels=equal,
                held=semantic["held"], decoded_denied=semantic["denied"], decoded_direction_veto=semantic["veto"],
                address_physical_keys={k:r["s5_key"] for k,r in sorted(addresses.items())},
                semantic_sha256=digest(canonical({**semantic,"named_by_source":
                                       [[list(k),v] for k,v in sorted(semantic["named_by_source"].items())]})))


def compile_case(base18, base17, base16, raw, declaration, *, strict=False):
    """Compile both layouts through the immutable wire writer and reopen independently."""
    _,mp=load_pinned(base18)
    model,source=project_region(raw,declaration,base18=base18)
    results={}
    proofs=[]
    for layout in ("A","B"):
        blob,m,_=mp.compile_profile(base17,base16,source,layout,strict=strict)
        independent=mp.read_profile(blob,m,expected_edition=m["edition_sha256"],base17=base17)
        p=witness_layout(independent,model)
        p["container_bytes"]=len(blob)
        proofs.append(p)
        results[layout]=(blob,m,independent)
    require(proofs[0]["semantic_sha256"]==proofs[1]["semantic_sha256"] and
            proofs[0]["edition_sha256"]!=proofs[1]["edition_sha256"],
            "permutation did not preserve source semantics or physical distinction")
    return dict(schema="omega019-held-osm-mp0-replay-v1",status=HOLD,
                base_commit=BASE18,logical_source_sha256=model["logical_source_sha256"],
                osm_sha256=model["source_sha256"], source_objects=model["object_counts"],
                outputs=proofs,release_medium=False, native_verified=False),results


def inspect_source(raw, *, base18):
    """Report full provenance fingerprints, not real addresses or raw database bytes."""
    m, g, _=neutral_osm(raw,base18=base18)
    inventory=Counter()
    missing_version=0
    for o in m["objects"]:
        missing_version += o["version"] is None
        for key in o["tags"]:
            inventory[key] += 1
    yes=lambda *groups: sum(any(x in k for x in groups)*v for k,v in inventory.items())
    missing=[]
    if not yes("oneway"):
        missing.append("direction-policy-tag-evidence")
    if not yes("restriction"):
        missing.append("turn-relation-evidence")
    if not yes("access","vehicle","motorcar"):
        missing.append("vehicle-access-evidence")
    if not yes("layer","level","bridge","tunnel"):
        missing.append("typed-grade-evidence")
    if not yes("addr:"):
        missing.append("civic-identity-evidence")
    missing.append("separate surveyed vehicle approach and effective date")
    return dict(schema="omega019-source-intake-only-v1",status=HOLD,
                source_sha256=m["source_sha256"],object_sha256=m["object_sha256"],
                object_counts=m["object_counts"],highway_occurrences=len(m["segments"]),
                unresolved_refs=len(m["missing"]),objects_without_version=missing_version,
                geographic_overlap_groups=len(m["coincident_xy"]),
                discovered_tag_keys=dict(sorted(inventory.items())),policy_obligations=len(m["obligations"]),
                missing_proof=missing, no_real_permission_inferred=True, real_MP0_created=False)


def output_cases(out, results, base17):
    require(out.name.endswith(".NON_DRIVABLE") and out.parent.is_dir() and not out.parent.is_symlink()
            and not os.path.lexists(out),"fresh .NON_DRIVABLE required")
    _,mp=incumbent()
    with tempfile.TemporaryDirectory(dir=out.parent,prefix=".road019-") as tmp:
        stage=Path(tmp)/out.name
        stage.mkdir(mode=0o700)
        for name,(blob,manifest,_) in results.items():
            mp.write_profile(stage/(name+".NON_DRIVABLE"),blob,manifest,base17=base17)
        out.mkdir(mode=0o700)
        try:
            os.rename(stage,out)
        except OSError:
            out.rmdir()
            raise


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base18",required=True,type=Path)
    cmd=p.add_subparsers(dest="command",required=True)
    i=cmd.add_parser("inspect"); i.add_argument("--osm",type=Path,required=True)
    for name in ("family","project","scale"):
        a=cmd.add_parser(name)
        a.add_argument("--base17",type=Path,required=True); a.add_argument("--base16",type=Path,required=True)
        if name=="family":
            a.add_argument("--parcels",type=int,default=3)
            a.add_argument("--variant",choices=TERRACE,default="terrace")
        if name=="project":
            a.add_argument("--osm",type=Path,required=True); a.add_argument("--declaration",type=Path,required=True)
        if name!="scale":
            a.add_argument("--strict",action="store_true")
            a.add_argument("--output",type=Path)
    a=p.parse_args(argv)
    try:
        _,mp=load_pinned(a.base18)
        if a.command=="inspect":
            value=inspect_source(mp.source_file(a.osm,2_000_000),base18=a.base18)
        elif a.command=="scale":
            profiles=[]
            for n in (2,3,4,8,12,16):
                for v in TERRACE:
                    raw,decl,_,_=make_region(n,v)
                    rec,_=compile_case(a.base18,a.base17,a.base16,raw,decl)
                    profiles.append(dict(parcels=n,variant=v,**rec))
            value=dict(schema="omega019-regional-scale-v1",status=HOLD,
                       physical_layouts=len(profiles)*2,profiles=profiles,
                       unsupported_semantics_held=True,real_MP0_created=False,native_verified=False)
        else:
            if a.command=="family":
                raw,decl,_,_=make_region(a.parcels,a.variant)
            else:
                raw=mp.source_file(a.osm,2_000_000)
                decl=incumbent()[0].read_config(a.declaration)
            value,results=compile_case(a.base18,a.base17,a.base16,raw,decl,strict=a.strict)
            if a.output:
                output_cases(a.output,results,a.base17)
        sys.stdout.buffer.write(canonical(value))
        return 0
    except (OSError,ValueError,TypeError,IndexError,KeyError,subprocess.SubprocessError) as e:
        if "held unsupported source policy:" in str(e):
            print("held:", e,file=sys.stderr)
            return 3
        print("refused:", e,file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
