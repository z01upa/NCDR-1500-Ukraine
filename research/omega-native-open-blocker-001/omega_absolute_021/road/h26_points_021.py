"""Exact private H26 input -> aggregate-only physical turn-incidence proof.

Checks the historical 16 candidates against concrete S4/S5 and ordered OSM
occurrences. Classifies historical unrepresented restriction relations without
writing a coordinate, key, raw relation, route, MP0, or release permission.
"""
from collections import Counter,defaultdict
from decimal import Decimal
from functools import lru_cache
from hashlib import file_digest
import importlib.util
from pathlib import Path
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
from scale_021 import ROOT, HOLD, canonical, digest, require

ZIP="a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
OSM="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
CROSS="1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7"
METRIC="2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
READER="af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d"
def stream(z, process):
    with z.open("DUAL-SOURCE.osm") as f:
        it=ET.iterparse(f,events=("start","end"))
        _,root=next(it)
        require(root.tag=="osm","invalid archive source")
        for ev,e in it:
            if ev=="end" and e.tag in ("node","way","relation"):
                process(e);root.remove(e)
def audit(baseline,private):
    import json
    with Path(private).open("rb") as f: require(file_digest(f,"sha256").hexdigest()==ZIP,"wrong archived snapshot")
    p=Path(baseline)/ROOT/"map_factory_002/h26_metric_readback.py"
    require(digest(p.read_bytes())==READER,"independent page reader drift")
    name="_o21_h26_readonly"; spec=importlib.util.spec_from_file_location(name,p)
    reader=importlib.util.module_from_spec(spec);sys.modules[name]=reader;spec.loader.exec_module(reader)
    wire=(p.parent/"H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab").read_bytes()
    require(digest(wire)==METRIC,"wrong strict physical MP0")
    npages=reader.word(wire,86,4)
    @lru_cache(maxsize=None)
    def page(i):
        require(0<=i<npages,"parcel identity out of range")
        a,b,c,d,off,logical,stored=struct.unpack_from("<4iI2H",wire,114+24*i)
        raw=reader.decode_stream(wire[off:off+stored],logical)
        return reader.parse_parcel(raw,(off,logical,stored),(a,b,c,d),2976)
    samples=defaultdict(list);inventory=Counter();holds=Counter();witness=[];via_groups=[]
    with zipfile.ZipFile(private) as z:
        with z.open("DUAL-SOURCE.osm") as f: require(file_digest(f,"sha256").hexdigest()==OSM,"foreign source")
        def classify(e):
            if e.tag!="relation": return
            tags={q.get("k"):q.get("v") for q in e.findall("tag")}
            if not tags.get("type","").startswith("restriction") and not any(k.startswith("restriction") for k in tags):return
            members=[(q.get("type"),int(q.get("ref")),q.get("role")) for q in e.findall("member")]
            roles=[(t,r) for t,_,r in members]
            mode=tags.get("restriction")
            if ("way","via") in roles:
                category="ordered-via-way"
                via_groups.append(members)
                holds["requires history across ordered via ways"]+=1
            elif roles==[("way","from"),("node","via"),("way","to")] and set(tags)=={"type","restriction"} and tags["type"]=="restriction" and mode in {
                "only_left_turn","only_right_turn","only_straight_on","no_left_turn","no_right_turn","no_straight_on"}:
                category="point-mandatory" if mode.startswith("only_") else "point-prohibitory"
                if len(samples[category])<8:samples[category].append((members,mode,e.get("id"),e.get("version")))
            else:
                category="other-or-scoped"
                if roles!=[("way","from"),("node","via"),("way","to")]: holds["member sequence/arity outside proved local form"]+=1
                if set(tags)!={"type","restriction"}: holds["additional or scoped source tags"]+=1
                if mode not in {"only_left_turn","only_right_turn","only_straight_on","no_left_turn","no_right_turn","no_straight_on"}:
                    holds["restriction kind outside proved local form"]+=1
            inventory[category]+=1
        stream(z,classify)
        wanted={(m[k][1],m[1][1]) for runs in samples.values() for m,*_ in runs for k in (0,2)}
        cw=z.read("FINAL-CROSSWALK.private.json");require(digest(cw)==CROSS,"foreign exact occurrence registry")
        rows=defaultdict(list)
        for r in json.loads(cw)["records"]:
            w,i,a,b,*_=r
            for n in (a,b):
                if (w,n) in wanted: rows[w,n].append(r)
        require(set(rows)==wanted and all(len(v)==1 for v in rows.values()),"historical point sample no longer unique")
        neednodes={n for v in rows.values() for n in v[0][2:4]};needways={w for w,n in wanted}|{w for ms in via_groups for t,w,_ in ms if t=="way"}
        source_nodes={};source_ways={}
        def selected(e):
            k=int(e.get("id"))
            if e.tag=="node" and k in neednodes:
                source_nodes[k]=tuple(round(Decimal(e.get(axis))*100_000) for axis in ("lon","lat"))
            if e.tag=="way" and k in needways: source_ways[k]=tuple(int(q.get("ref")) for q in e.findall("nd"))
        stream(z,selected)
    via_acct=Counter()
    for ms in via_groups:
        # Preserve the XML via order; from/to roles, not a coordinate sort, place terminals.
        groups={r:[i for t,i,role in ms if (t,role)==("way",r)] for r in ("from","via","to")}
        if len(groups["from"])!=1 or len(groups["to"])!=1 or len(ms)!=sum(map(len,groups.values())):
            via_acct["ambiguous-or-unsupported-member-shape"]+=1;continue
        ordered=groups["from"]+groups["via"]+groups["to"]
        if any(w not in source_ways for w in ordered):
            via_acct["one-or-more-member-ways-not-in-snapshot"]+=1;continue
        contacts=[len(set(source_ways[a])&set(source_ways[b])) for a,b in zip(ordered,ordered[1:])]
        if 0 in contacts: result="disjoint-successive-way-references"
        elif any(c!=1 for c in contacts):result="nonunique-successive-way-contact"
        else:result="unique-adjacent-topological-contacts-only"
        via_acct[result]+=1
    ok=Counter();physical=set();held_masks=set()
    for category,runs in samples.items():
        for members,kind,rid,version in runs:
            via=members[1][1];sides=[]
            for way in (members[0][1],members[2][1]):
                w,i,a,b,forward,h0,h1,copies=rows[way,via][0]
                require(source_ways[w][i:i+2]==(a,b) and a!=b and (a<b)==forward,"source occurrence moved")
                endpoints=sorted((a,b));keys=[tuple(h0),tuple(h1)]; side=endpoints.index(via)
                require(len(copies)==len({p for p,h in keys}) and {q[0] for q in copies}=={p for p,h in keys},"seam copy missing")
                via_arm=None
                for p,e,*pair in copies:
                    block=page(p);edge=block.edges[e];physical.add((p,e))
                    require(len(pair)==2 and tuple(map(tuple,pair))==edge.ends,"foreign edge locator")
                    for j,(n,(home,h),(external,slot)) in enumerate(zip(endpoints,keys,edge.ends,strict=True)):
                        require(page(home).positions[h]==source_nodes[n] and external==(p!=home),"source/head location mismatch")
                        if external:require(block.foreign[slot]==source_nodes[n],"external S2 location mismatch")
                        else:require(slot==h and block.heads[h][e]==j,"S4/S5 endpoint incidence mismatch")
                    require(reader.model(source_nodes[a],source_nodes[b])[0]==edge.length,"independent metric drift")
                    if p==keys[side][0]:via_arm=(keys[side],e,side);held_masks.add(edge.detail[2+side])
                require(via_arm is not None,"missing physical via head")
                sides.append(via_arm)
            require(sides[0][0]==sides[1][0] and sides[0][1]!=sides[1][1],"different via head or same S5 arm")
            ok[category]+=1;witness.append([rid,version,kind,sides])
    require(sum(ok.values())==16,"wrong O19 candidate population")
    return dict(schema="o21-held-historical-point-incidence",status=HOLD,
        archive_sha256=ZIP,source_sha256=OSM,crosswalk_sha256=CROSS,metric_mp0_sha256=METRIC,
        restriction_relation_inventory=dict(sorted(inventory.items())),
        via_way_origin_chain_counts=dict(sorted(via_acct.items())),via_way_native_projection=False,
        unresolved_reason_counts_may_overlap=dict(sorted(holds.items())),
        point_sample="first 8 of each strict local form in exact original XML order",
        point_pairs_with_distinct_physical_S5_on_same_S4=dict(sorted(ok.items())),
        unique_physical_S5_examined=len(physical), distinct_parcels_read=page.cache_info().currsize,
        raw_stored_selected_endpoint_masks=sorted(held_masks),
        ordered_incidence_witness_sha256=digest(canonical(witness)),
        boundary="Source-to-wire incidence and stored metric only; current access, applicability and native turn behavior not proved.",
        real_projection=False,real_routes=False,protected_inputs_modified=False)
if __name__=="__main__":
    import argparse,json
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path);p.add_argument("archive",type=Path);a=p.parse_args()
    print(json.dumps(audit(a.baseline,a.archive),indent=2,sort_keys=True))
