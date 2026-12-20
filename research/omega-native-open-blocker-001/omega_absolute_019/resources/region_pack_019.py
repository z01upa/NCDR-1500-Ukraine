"""Generalized ordinary address transaction for a named *fictional* MP0.

Resources are keyed by role. Names/PDX/explicit corners have separate source
domains. This library consumes already compiled S8 singleton claims, does not
invent roads, access, implicit corners or a ZONE.CFG. All bytes are disabled.
"""
from pathlib import Path
import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile

from address_evidence_019 import (IdentityIndex, need, prepare_approaches, token)

SCHEMA = "omega019-reviewed-fictional-region-resources-v1"
SCOPE = "FICTIONAL LAB REGION; NON_DRIVABLE"
TREE = "research/omega-native-open-blocker-001"
BASE18 = "d5d0c757b608987c272a46f439a170fe76117e85"
BASE17 = "712d4f60d86d3ce3b36453929fe5386ffc755605"
BASE16 = "ee85fdb6b2f02438f717166de725df54c5fe9ee6"
ZONE_HOLD = "UNRESOLVED_NO_AUTHOR_CFG"
ROLES = frozenset(("MP0","RT","FEA","PDX","RD","CTY","RL","IOF","IL","CT","CL","ZONE.CFG"))
SEARCH = frozenset(("CT","CL","RT","RL"))
NAMES = frozenset(("CTY","RD","TYP"))
CORNERS = frozenset(("IOF","IL"))
BRIDGE_STREETS = {
    "EAST_BEND": "EAST", "ELM_BRIDGE": "WEST", "GOAL_ROAD": "EAST",
    "PRIVATE_SPUR": "EAST", "SUMMIT_ROAD": "WEST", "UPPER_LANE": "WEST",
    "WEST_BEND": "WEST", "WEST_LANE": "WEST",
}


def context(repo18, repo17):
    """Only pinned ordinary helper sources. Callers may provide these paths themselves."""
    for p, expect in ((repo18, BASE18), (repo17, BASE17)):
        need(subprocess.check_output(["git","--no-replace-objects","-C",str(p),"rev-parse","HEAD"],
                                      text=True,timeout=15).strip() == expect,
             "wrong immutable helper checkout")
    for p in (repo18/TREE/"omega_absolute_018"/"road",
              repo18/TREE/"omega_absolute_018"/"resources",
              repo17/TREE/"omega_absolute_017"/"resources"):
        if str(p) not in sys.path:
            sys.path.insert(0, str(p))


def old_reader():
    import search_read_018 as sr
    return sr.legacy()


def _domain(road, spec):
    r = old_reader()
    need(type(spec) is dict and set(spec) == {"schema","scope","source_sha256","localities",
         "streets","addresses","corners","catalogs","bounds"} and spec["schema"] == SCHEMA
         and spec["scope"] == SCOPE and spec["source_sha256"] == road["source_sha256"],
         "wrong fictional spec or graph source binding")
    i = IdentityIndex(spec["localities"], spec["streets"])
    g = r.named_graph(road)
    match = {k: (g["street_ids"][k], v) for k,v in g["street_names"].items()}
    need({s: n for s,n in match.values()} == {s: a["wire_label"] for s,a in i.streets.items()},
         "RD cannot be relabeled or assigned to unsupported civic identity")
    towns, ords = i.wire()
    return i, g, towns, {rd: ords[s] for rd,(s,_) in match.items()}


def _corners(spec, g):
    """Do not synthesize an empty owner or unproved implicit-mode hint."""
    need(type(spec) is list and len(spec) <= 4096, "invalid corner attestations")
    out = {rd: [] for rd in g["street_names"]}
    identities = {v:k for k,v in g["street_ids"].items()}
    heads = {}
    for key,v in g["heads"].items():
        ident = v["node"], tuple(v["xyz"])
        need(ident not in heads, "ambiguous typed head")
        heads[ident] = (key, v)
    seen = set()
    for q in spec:
        need(type(q) is dict and set(q) == {"owner","target","node","typed_xyz","evidence"} and
             all(token(q[k]) for k in ("owner","target","node","evidence")) and
             type(q["typed_xyz"]) is list and len(q["typed_xyz"]) == 3 and
             all(type(x) is int for x in q["typed_xyz"]), "need explicit source corner evidence")
        need(q["owner"] in identities and q["target"] in identities, "unknown directed corner role")
        owner, target = identities[q["owner"]], identities[q["target"]]
        p = heads.get((q["node"],tuple(q["typed_xyz"])))
        need(owner != target and (owner,target) not in seen and
             p and {owner,target} <= p[1]["rd"], "corner lacks unique typed S4 membership")
        seen.add((owner,target))
        out[owner].append((target, p[0], g["street_names"][target].encode("ascii")))
    out = {k: tuple(sorted(v)) for k,v in out.items()}
    held = tuple(k for k,v in out.items() if not 2 <= len(v) < 96)
    return out,held


def _pd_intent(spec, towns, owners, g, fit):
    p = spec["bounds"]
    need(type(p) is list and len(p) == 4 and
         all(type(x) is int and -(1 << 30) <= x < 1 << 30 for x in p) and
         p[0] < p[2] and p[1] < p[3], "unsupported catalog bounding rectangle")
    categories = spec["catalogs"]
    need(type(categories) is list and len(categories) <= 10, "bounded explicit PDX categories")
    order = []
    have = set()
    coverage = set()
    for c in categories:
        need(type(c) is dict and set(c) == {"name","code","pitch","primary","secondary"} and
             type(c["code"]) is int and 9170 <= c["code"] <= 9179 and c["code"] not in have and
             type(c["name"]) is str and 0 < len(c["name"]) <= 62 and c["name"].isascii() and
             all(ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 " for ch in c["name"]),
             "undocumented or malformed explicit lab PDX category")
        have.add(c["code"])
        pitch = c["pitch"]
        need(type(pitch) is list and len(pitch) == 2 and
             all(type(x) is int and 0 < x < 1 << 24 for x in pitch),
             "unsupported PDX grid pitch")
        grid = ((p[2]-p[0]+pitch[0]-1)//pitch[0], (p[3]-p[1]+pitch[1]-1)//pitch[1])
        need(grid[0]*grid[1] <= 65535, "PDX grid cardinality limit")
        decks = []
        for kind in ("primary","secondary"):
            arr = c[kind]
            need(type(arr) is list and 0 < len(arr) <= 128, "explicit two catalogue plans required")
            seen = set()
            dy = []
            for a in arr:
                need(type(a) is list and len(a) == 3 and token(a[0]) and a[0] in fit and
                     a[0] not in seen and type(a[1]) is int and 1 <= a[1] <= 7 and
                     type(a[2]) is int and 1 <= a[2] <= 3,
                     "missing typed address or independent PDX selector")
                seen.add(a[0])
                coverage.add(a[0])
                ck,key,h = fit[a[0]]
                x,y = h["xy"]
                cty = owners[h["rd"]]
                need(p[0] <= x < p[2] and p[1] <= y < p[3], "address exceeds PDX bounds")
                cell = (x-p[0])//pitch[0]*grid[1]+(y-p[1])//pitch[1]
                label = g["street_names"][h["rd"]]
                values=(a[0].replace("_"," "),label,ck.number,cty,towns[cty],
                        "FICTIONAL HOUSE TEST",x,y,key,a[1],a[2])
                dy.append((cty if kind=="primary" else cell, values))
            decks.append(tuple(sorted(dy,key=lambda x:(x[0],x[1][0]))))
        order.append((c["code"],c["name"],pitch,grid,decks))
    need(not categories or coverage == set(fit), "orphan explicit PDX address")
    return order


def _name_bytes(repo16,road,g,towns,owners):
    import author_pack_017 as a
    r = old_reader()
    common = r.common_prefix(road)
    ordinary = a.compile_names(road,g,common,towns)
    # New functionality: RD administrative owner is selected independently of
    # physical parish, street label and legacy constant zero.
    rd = bytearray(ordinary["RD"])
    for n,o in owners.items():
        struct.pack_into("<I",rd,94+60*n,o)
    ordinary["RD"] = bytes(rd)
    return ordinary


def _names(road,spec,wires):
    """Re-decode the authoritative localities, RD ownership, extents and TYP."""
    from search_read_018 import sources,unpack_physical
    r = old_reader()
    i,g,towns,owners = _domain(road,spec)
    need(NAMES <= wires.keys(), "missing ordinary civic name bytes")
    logical = {k: wires[k] if k=="RD" else unpack_physical(wires[k])[0] for k in NAMES}
    view = sources(road,logical["RD"],logical["CTY"],logical["TYP"])
    need(tuple(t.encode("ascii") for t in towns) == view.cities and
         tuple(owners[j] for j in g["street_names"]) == view.city_of_rd,
         "CTY/RD physical ownership disagrees with explicit administration")
    return i,g,towns,owners,logical,view


def names_view(road,spec,wires):
    _,g,towns,owners,l,view = _names(road,spec,wires)
    return {**g,"cities":towns,"city_of_rd":owners,"logical":l,
            "common_prefix":view.common,"edition_sha256":road["edition_sha256"],
            "revision_sha256":road["revision_sha256"]}


def _pdx_bytes(repo16, prep, towns, common, bounds):
    import author_pack_017 as a
    lib = a.helpers(repo16)
    _,_,_,pkg,pr,se = lib
    def row(values):
        title,label,n,city,cname,note,x,y,key,s2,s3=values
        return (a.ascii_field(title)+a.ascii_field(label)+struct.pack(">II",n,city)+
                a.ascii_field(cname)+a.ascii_field(note)+struct.pack(">iiIII",x,y,key,s2,s3))
    cats = tuple(pkg.Category(code,a.ascii_field(title)[:-1],len(decks[0]),1,tuple(pitch),
                             tuple(row(val) for _,val in decks[0]),
                             tuple(row(val) for _,val in decks[1]))
                 for code,title,pitch,_grid,decks in prep)
    logical = common + b"\x1a" + bytes(9) + pkg.compile_body(pr,se,tuple(bounds),len(towns),cats)
    return pkg.pack_zip1(logical)


def _corner_bytes(g, graph_witness, common):
    import author_pack_017 as a
    from author_search_018 import wrap_zip1
    data, hints = bytearray(),bytearray()
    for k in g["street_names"]:
        seq = graph_witness[k]
        hints += struct.pack("<IH",94+len(data),len(seq))
        for target,key,label in seq:
            data += struct.pack("<II",target,key)+bytes(3)+label+b"\0"
    return {"IOF":wrap_zip1(a.envelope(common,"IOF",len(graph_witness),hints)),
            "IL":wrap_zip1(a.envelope(common,"IL",sum(map(len,graph_witness.values())),data))}


def compile_pack(repo16,road,spec):
    """Build ordinary name/search, independently selected PDX, explicit corners."""
    from author_search_018 import compile_search,wrap_zip1
    r=old_reader()
    i,g,towns,owners = _domain(road,spec)
    fit = prepare_approaches(i,g,spec["addresses"])
    c,held = _corners(spec["corners"],g)
    prep = _pd_intent(spec,towns,owners,g,fit)
    ordinary = _name_bytes(repo16,road,g,towns,owners)
    search = compile_search(road,ordinary["RD"],ordinary["CTY"],ordinary["TYP"])
    wires = {**search,**{k:v if k=="RD" else wrap_zip1(v) for k,v in ordinary.items()}}
    if prep:
        wires["PDX"] = _pdx_bytes(repo16,prep,towns,r.common_prefix(road),spec["bounds"])
    if not held:
        wires.update(_corner_bytes(g,c,r.common_prefix(road)))
    _,receipt=read_pack(road,spec,wires)
    return wires,receipt


def read_pack(road,spec,wires):
    """Independent wire readback anchored to this edition, not just valid offsets."""
    from search_read_018 import read_search,unpack_physical
    r=old_reader()
    i,g,towns,owners,l,view=_names(road,spec,wires)
    common, names = view.common,g["street_names"]
    expected,held=_corners(spec["corners"],g)
    fit=prepare_approaches(i,g,spec["addresses"])
    prep=_pd_intent(spec,towns,owners,g,fit)
    rolegroups=NAMES|SEARCH|({"PDX"} if prep else set())|(CORNERS if not held else set())
    need(set(wires)==rolegroups,"wire claims an incomplete or unsupported resource combination")
    s=read_search(road,l["RD"],l["CTY"],{k:wires[k] for k in SEARCH},l["TYP"])
    l.update(s.logical)
    pdx=None
    if prep:
        logical,index=r.zip_read(wires["PDX"])
        r.unwrap("PDX",logical,common)
        l["PDX"]=logical
        pdx=r.pdx_body(logical,index,towns,g,names)
        need(tuple(pdx["bounds"])==tuple(spec["bounds"]) and
             tuple(pdx["categories"])==tuple(x[0] for x in prep), "PDX physical catalogue set changed")
        for code,title,pitch,grid,decks in prep:
            actual=pdx["categories"][code]
            need(actual[:4]==(title,1,len(decks[0]),tuple(pitch)+grid),
                 "PDX catalogue metadata differs from explicit selectors")
            for u,d in zip(actual[4:],decks,strict=True):
                flat=tuple((block[0],z[:-1]) for block,rr in u for z in rr)
                need(flat==d,"PDX item or independent catalogue selector changed")
    corners=None
    if not held:
        l.update({k:unpack_physical(wires[k])[0] for k in CORNERS})
        counts={k:r.unwrap(k,l[k],common) for k in CORNERS}
        boxes={}
        for n in names:
            xy=[e["typed_xyz"][:2] for v in g["edges"].values() if v["rd"]==n for e in v["ends"]]
            xs,ys=zip(*xy)
            boxes[n]=(min(xs),min(ys),max(xs),max(ys))
        corners=r.corners(l,counts,g,names,boxes)
        need(corners==expected,"ordinary directed IL witness differs from declaration")
    reasons={}
    if held:
        reasons["IOF"]=reasons["IL"]="owners_without_2plus_explicit_targets; implicit mode never inferred"
    if not prep:
        reasons["PDX"]="no explicitly reviewed primary and secondary catalogues"
    reasons["ZONE.CFG"]=ZONE_HOLD
    receipt=dict(schema="omega019-region-resource-readback-v1",status="BLOCKER 001 / NO_GO",
       configuration_sha256=r.sha(r.encode(spec)),edition_sha256=road["edition_sha256"],
       revision_sha256=road["revision_sha256"],source_sha256=road["source_sha256"],
       files={k:dict(bytes=len(v),sha256=r.sha(v),logical_sha256=r.sha(l[k]))
              for k,v in sorted(wires.items())},
       cartographic_roles_emitted=len(set(wires)&ROLES),
       role_status={k:("LAB_READ_BACK" if k in wires else reasons.get(k,"SEPARATE_MP0_OR_FEA_RECIPE"))
                    for k in sorted(ROLES)},
       companion_typ="LAB_READ_BACK",search=s.receipt,pdx_rows=pdx["rows"] if pdx else [0,0],
       named_road_count=len(names),s8_claims=len(fit),iof_held_rd_ordinals=list(held),
       explicit_ildirections=sum(map(len,(corners or {}).values())),
       cty_duplicate_display_domains=sum(len(v)>1 for v in i.by_name.values()),
       street_duplicate_display_domains=sum(len(v)>1 for v in i.street_names.values()),
       live_oem_open=False,physical_zone_written=False,real_address_claims=0,
       installed=False,iso_created=False,accepted_gates=[])
    return {**g,"cities":towns,"city_of_rd":owners,"logical":l,
            "edition_sha256":road["edition_sha256"],"revision_sha256":road["revision_sha256"],
            "common_prefix":common,"pdx":pdx,"corners":corners,"search":s},receipt


def fictional_spec(road,localities,street_locality,canonical_names,*,bounds,categories,corners=None):
    """Adapter for test generators only; don't call with real geographic data.

    Fictional source claims are already explicitly authored and re-decoded as
    typed S8. This convenience supplies fictional witness ref names solely
    for regression. The supplied locality table and owners are not inferred.
    """
    r=old_reader()
    need(set(street_locality)==set(canonical_names)=={a["street_id"] for a in road["roads"]},
         "fixture must explicitly bind each street locality and display name")
    g=r.named_graph(road); by={a["street_id"]:n for n,a in zip(
        g["street_names"].values(),road["roads"],strict=True)}
    sts=[dict(id=k,locality=street_locality[k],name=canonical_names[k],wire_label=by[k])
         for k in sorted(by)]
    bins=[]
    for n,h in enumerate(sorted(road["addresses"],key=lambda z:z["claim"])):
        ident=h["claim"]
        need(token(ident),"bad fictional claim")
        row=g["edges"][h["s5_key"]]
        bins.append({"claim":ident,"locality":street_locality[h["street_id"]],
          "street":h["street_id"],"number":str(h["number"]),"side":h["side"],
          "position":h["position_class"],"part":h["part"],"edge":h["edge"],
          "xy":list(h["xy"]),"doorway_xy":list(h["doorway_xy"]),
          "endpoints":[[x["node"],list(x["typed_xyz"])] for x in row["ends"]],
          "parity":"ODD" if h["number"]%2 else "EVEN",
          "access":"EXPLICIT_FICTIONAL_VEHICLE_APPROACH",
          "evidence":{k:f"FIXTURE_{j}_{n}" for j,k in enumerate(
                      ("address","vehicle_access","approach"))}})
    return dict(schema=SCHEMA,scope=SCOPE,source_sha256=road["source_sha256"],
                localities=localities,streets=sts,addresses=bins,corners=corners or [],
                catalogs=categories,bounds=bounds)


def bridge_spec(road):
    need({(h["claim"],h["street_id"],h["number"],h["side"]) for h in road["addresses"]}==
         {("WEST_DOOR","WEST_LANE",20,0),("EAST_DOOR","GOAL_ROAD",42,0)},
         "not the explicit BRIDGES civic fixture")
    names={k:k.replace("_"," ") for k in BRIDGE_STREETS}
    # The two official-looking mock names intentionally collide. Explicit
    # qualifiers are the author's wire input, not a runtime alias hypothesis.
    names["WEST_BEND"]=names["EAST_BEND"]="BEND"
    names["WEST_LANE"]=names["UPPER_LANE"]="LANE"
    return fictional_spec(road,[{"id":"WEST","name":"BRIDGE LAB","wire_label":"WEST BRIDGE LAB"},
          {"id":"EAST","name":"BRIDGE LAB","wire_label":"EAST BRIDGE LAB"}],
        BRIDGE_STREETS,names,bounds=[-250,-250,1200,750],categories=[
        dict(code=9170,name="BRIDGES CIVIC LAB",pitch=[300,200],
             primary=[["WEST_DOOR",1,1],["EAST_DOOR",2,1]],
             secondary=[["EAST_DOOR",4,2],["WEST_DOOR",3,3]])])


def terrace_spec(road, *, variant="terrace"):
    """Explicit two-mode author plan for the generated TERRACE/SWITCHBACK family.

    These witness pairs are declared here independently of the emitted S4
    adjacency. The wire reader checks them; it never selects all topological
    pairs. Some omissions are intentional, so reciprocal implications fail.
    """
    need(variant in ("terrace","switchback"), "unreviewed generated civic fixture")
    gs={k:("UP" if k in {"CAP","OVERLOOK","GALLERY"} else "GROUND")
        for k in ("APPROACH","ARC","CAP","DIRECT","GALLERY","LINK","OVERLOOK","RETURN")}
    need({h["claim"] for h in road["addresses"]}=={"START_DOOR","END_DOOR"} and
         {q["street_id"] for q in road["roads"]}=={"LAB_"+k for k in gs},
         "not the generated TERRACE civic source")
    geo={
        "N2T":[2080,0,0], "N2U":[2160,0,0], "N2V":[2095,80 if variant=="terrace" else -80,0],
        "N2Y":[2080,0,2 if variant=="terrace" else -2],
        "N2Z":[2140,170,2 if variant=="terrace" else -2],
        "N30":[2030,170,2 if variant=="terrace" else -2],
    }
    chosen=(
        ("APPROACH","ARC","N2T"),("APPROACH","DIRECT","N2T"),
        ("ARC","APPROACH","N2T"),("ARC","RETURN","N2V"),
        ("DIRECT","ARC","N2T"),("DIRECT","RETURN","N2U"),
        ("LINK","DIRECT","N2U"),("LINK","RETURN","N2U"),
        ("RETURN","ARC","N2V"),("RETURN","LINK","N2U"),
        ("GALLERY","OVERLOOK","N2Y"),("GALLERY","CAP","N30"),
        ("OVERLOOK","GALLERY","N2Y"),("OVERLOOK","CAP","N2Z"),
        ("CAP","GALLERY","N30"),("CAP","OVERLOOK","N2Z"),
    )
    corners=[dict(owner="LAB_"+a,target="LAB_"+z,node=h,typed_xyz=geo[h],
                  evidence="TERRACE_REVIEWED_CORNER_"+str(n)) for n,(a,z,h) in enumerate(chosen)]
    return fictional_spec(road,[{"id":"GROUND","name":"TERRACE LAB","wire_label":"GROUND TERRACE LAB"},
                 {"id":"UP","name":"TERRACE LAB","wire_label":"UPPER TERRACE LAB"}],
          {"LAB_"+k:v for k,v in gs.items()},{"LAB_"+k:k for k in gs},
          bounds=[1950,-250,6100,600],categories=[
          dict(code=9170,name="TERRACE CIVIC LAB",pitch=[250,200],
               primary=[["START_DOOR",1,1],["END_DOOR",2,1]],
               secondary=[["END_DOOR",4,2],["START_DOOR",3,3]])],corners=corners)


def save(target,wires,receipt):
    r=old_reader()
    need(target.name.endswith(".NON_DRIVABLE") and target.parent.is_dir() and
         not target.parent.is_symlink() and not os.path.lexists(target),"fresh disabled directory required")
    separate=Path(tempfile.mkdtemp(prefix=".held-civic-",dir=target.parent))
    try:
        for role,data in sorted(wires.items()):
            ext = "logical" if role=="RD" else "zip1"
            p=separate/f"{role}.NON_DRIVABLE.{ext}"
            with p.open("xb") as f:
                f.write(data)
            need(p.read_bytes()==data,"lab output verification failed")
        (separate/"REGION-RESOURCE-019.json").write_bytes(r.encode(receipt))
        need(not os.path.lexists(target),"output appeared during staging")
        separate.rename(target)
    finally:
        if separate.exists():
            shutil.rmtree(separate)


def main():
    q=argparse.ArgumentParser(description=__doc__)
    for k in ("repo18","repo17","repo16","road","output"):
       q.add_argument("--"+k,type=Path,required=True)
    q.add_argument("--spec",type=Path,help="direct review input, waived only for the exact BRIDGES fixture")
    a=q.parse_args()
    try:
        context(a.repo18,a.repo17)
        from mp0_container_018 import open_profile
        road=open_profile(a.road,base17=a.repo17)
        s=old_reader().parse(old_reader().bounded(a.spec)) if a.spec else bridge_spec(road)
        wires,rec=compile_pack(a.repo16,road,s)
        save(a.output,wires,rec)
        sys.stdout.buffer.write(old_reader().encode(rec))
    except (ValueError,KeyError,TypeError,OSError,ImportError,struct.error,subprocess.SubprocessError) as exc:
        q.exit(2,"region resource pack held: "+str(exc)+"\n")


if __name__=="__main__":
    main()
