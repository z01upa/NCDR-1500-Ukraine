"""Incrementally callable resource compiler for wire-read, held MP0s.

Uses byte-compatible ordinary ZIP1/search/POI/corner primitives. The named
road index is built once per compilation rather than invoking the previous
16-parcel reader separately for each dependent resource. No ZONE.CFG or ABC
writer, no inference of implicit corners, and no native compatibility claim.
"""
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import struct
import subprocess
import sys

from named_wire_021 import MAX_PARCELS, named_index, require

TREE = Path("research/omega-native-open-blocker-001")
BASE = "4789125977a83f0e11e2693dffc0403a06fe910f"
SCHEMA = "omega021-resource-factory-held-v1"
HOLD = "BLOCKER 001 / NO_GO"
SEARCH = frozenset(("CT","CL","RT","RL"))
NAMES = frozenset(("RD","CTY","TYP"))
CORNERS = frozenset(("IOF","IL"))
ROLES = SEARCH | NAMES | CORNERS | {"PDX","MP0","FEA","ZONE.CFG"}
TYPED_DIRS = (("omega_absolute_019/resources", ("address_evidence_019","region_pack_019","zone_dependency_019")),
              ("omega_absolute_018/resources", ("author_search_018","search_read_018")),
              ("omega_absolute_017/resources", ("author_pack_017","pack_read_017")),
              ("omega_absolute_017/road", ("road_readback_017",)))
SOURCE_LAYOUTS = ("A","B")


def sha(raw):
    return sha256(raw).hexdigest()


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False)+"\n").encode("ascii")


def configure(base20):
    """Use only the historical public helper bytes pinned in OMEGA 020."""
    p = Path(base20).resolve(strict=True)
    cmd = ("git","--no-replace-objects","-C",str(p))
    require(subprocess.check_output((*cmd,"rev-parse","HEAD"),text=True,timeout=15).strip()==BASE,
            "exact O20 helper checkout required")
    for rel, mods in TYPED_DIRS:
        for mod in mods:
            member = TREE / rel / (mod + ".py")
            source = p / member
            pinned = subprocess.check_output((*cmd,"show",f"{BASE}:{member.as_posix()}"),timeout=15)
            require(not source.is_symlink() and source.read_bytes()==pinned and
                    (mod not in sys.modules or Path(sys.modules[mod].__file__).read_bytes()==pinned),
                    f"wrong historical resource helper: {mod}")
        if str(p/TREE/rel) not in sys.path:
            sys.path.append(str(p/TREE/rel))


def modules():
    pack, sr, writer, legacy = (import_module(x) for x in (
        "region_pack_019","search_read_018","author_search_018","author_pack_017"))
    return pack,sr,writer,legacy


def domain(road,spec,graph=None):
    p,sr,_,_ = modules()
    require(type(spec) is dict and set(spec) == {"schema","scope","source_sha256","localities",
              "streets","addresses","corners","catalogs","bounds"} and spec["schema"] == p.SCHEMA and
            spec["scope"] == p.SCOPE and spec["source_sha256"] == road["source_sha256"],
            "fictional civic specification does not bind exact road source")
    g = named_index(road) if graph is None else graph
    idx = p.IdentityIndex(spec["localities"], spec["streets"])
    require({g["street_ids"][rd]:name for rd,name in g["street_names"].items()} ==
            {s:v["wire_label"] for s,v in idx.streets.items()},
            "administrative source may not relabel exact S7")
    towns, by_id = idx.wire()
    owners = tuple(by_id[g["street_ids"][rd]] for rd in g["street_names"])
    prep = p.prepare_approaches(idx,g,spec["addresses"])
    return (g, idx, towns, owners, prep, sr.legacy().common_prefix(road))


def logical_names(road, d):
    """Allocate ordinary names and administrative owners from one exact index."""
    _,_,_,legacy = modules()
    g,_,towns,owners,_,common = d
    ct = bytearray()
    rd = bytearray()
    suffixes = {s:i for i,s in enumerate(dict.fromkeys(v["suffix"] for v in road["roads"]))}
    for i, town in enumerate(towns):
        row = bytearray(178)
        struct.pack_into("<I", row, 0, i)
        row[34:110] = legacy.ascii_field(town,76)
        ct.extend(row)
    for i, v in enumerate(road["roads"]):
        row = bytearray(60)
        struct.pack_into("<I",row,0,owners[i])
        struct.pack_into("<H",row,5,suffixes[v["suffix"]])
        a,b,c,z = g["extents"][i]
        struct.pack_into("<4i",row,8,a,b,c-a,z-b)
        row[24:] = legacy.ascii_field(v["stem"],36)
        rd.extend(row)
    typ = b"".join(bytes(13)+legacy.ascii_field(z,41,optional=True) for z in suffixes)
    return {key:legacy.envelope(common,key,n,body) for key,n,body in
            (("CTY",len(towns),ct),("RD",len(owners),rd),("TYP",len(suffixes),typ))}


def search_wires(src):
    """Reuse the verified physical node and ZIP1 primitives with indexed input."""
    _,_,w,_ = modules()
    groups = defaultdict(list)
    for i,(owner,name) in enumerate(zip(src.city_of_rd,src.names,strict=True)):
        groups[owner].append((name,i))
    ordered = sorted(groups,key=src.cities.__getitem__)
    ct,np = w.subtree(tuple(src.cities[i] for i in ordered))
    cl,rt,rl = bytearray(),bytearray(),bytearray()
    first=0
    for owner in ordered:
        cl += struct.pack("<I36sI",owner,src.cities[owner],len(rt))
        group=sorted(groups[owner])
        tree,n = w.subtree(tuple(k for k,_ in group))
        rt += struct.pack("<3I",first,first+len(group)-1,n)+tree
        for name,rd in group:
            rl += struct.pack("<I3x46s8x",rd,name)
        first+=len(group)
    return {role:w.wrap_zip1(w.header(src.common,role,n,body)) for role,n,body in
            (("CT",np,ct),("CL",len(ordered),cl),("RT",0,rt),("RL",first,rl))}


def read_names(road,d,wires):
    """Re-decode all physical civic names, bounds, ownership and type suffixes."""
    _,s,_,_ = modules()
    g,_,towns,owners,_,common = d
    require(NAMES <= wires.keys(), "ordinary civic member missing")
    logical={k:wires[k] if k=="RD" else s.unpack_physical(wires[k])[0] for k in sorted(NAMES)}
    n,raw=s.envelope(logical["CTY"],"CTY",common)
    require(n==len(towns) and len(raw)==178*n, "CTY count differs from approved locality domain")
    cities=[]
    for i in range(n):
        rec=raw[178*i:178*(i+1)]
        t=s.text_slot(rec[34:110])
        require(int.from_bytes(rec[:4],"little")==i and not any(rec[4:34]+rec[110:]) and
                t.decode("ascii")==towns[i],"CTY record differs from exact locality")
        cities.append(t)
    n,raw=s.envelope(logical["TYP"],"TYP",common)
    suffixes=tuple(dict.fromkeys(r["suffix"].encode("ascii") for r in road["roads"]))
    require(n==len(suffixes) and len(raw)==54*n, "TYP count outside source suffix domain")
    for i,x in enumerate(suffixes):
        rec=raw[54*i:54*(i+1)]
        require(not any(rec[:13]) and s.text_slot(rec[13:],allow_empty=True)==x,
                "physical TYP changed")
    n,raw=s.envelope(logical["RD"],"RD",common)
    require(n==len(owners) and len(raw)==60*n, "incomplete named-road RD table")
    joined=[]
    for i in range(n):
        rec=raw[60*i:60*(i+1)]
        owner,t = int.from_bytes(rec[:4],"little"),int.from_bytes(rec[5:7],"little")
        a,b,c,z=g["extents"][i]
        stem=s.text_slot(rec[24:])
        require(owner==owners[i] and not (rec[4] or rec[7]) and t<len(suffixes) and
                suffixes[t].decode("ascii")==road["roads"][i]["suffix"] and
                stem.decode("ascii")==road["roads"][i]["stem"] and
                struct.unpack_from("<4i",rec,8)==(a,b,c-a,z-b),
                "physical RD owner or bounding box outside exact named S7 set")
        label=stem+(b" "+suffixes[t] if suffixes[t] else b"")
        require(label.decode("ascii")==g["street_names"][i], "physical RD vocabulary mismatch")
        joined.append(label)
    return s.Sources(common, tuple(cities),tuple(joined),owners,g["by_rd"],g["logical_by_rd"],
                     {k:sha(raw) for k,raw in logical.items()}),logical


def read_search(road,src,wires):
    """Independent decode of backed ZIP1 nodes, exact and prefix search."""
    _,s,_,_ = modules()
    physical, logical, bodies, counts = {},{},{},{}
    for k in sorted(SEARCH):
        wire=wires[k]; raw,np=s.unpack_physical(wire)
        logical[k]=raw
        counts[k],bodies[k]=s.envelope(raw,k,src.common)
        physical[k]=dict(sha256=sha(wire),logical_sha256=sha(raw),bytes=len(wire),
                         logical_bytes=len(raw),zip1_blocks=np)
    ct,cl,rt,rl=(bodies[k] for k in ("CT","CL","RT","RL"))
    require(len(ct)==14*counts["CT"] and len(cl)==44*counts["CL"] and
            len(rl)==61*counts["RL"]==61*len(src.names),"search section extent or owner domain")
    expected_order=tuple(sorted(set(src.city_of_rd),key=src.cities.__getitem__))
    city_labels=tuple(src.cities[i] for i in expected_order)
    rows=tuple(struct.iter_unpack("<I36sI",cl))
    require(tuple(i for i,_,_ in rows)==expected_order and
            tuple(s.text_slot(label) for _,label,_ in rows)==city_labels,
            "CL does not prove exact named-RD domains")
    city_tree=s.trie_read(ct,city_labels)
    for i,label in enumerate(city_labels):
        require(s.lookup(city_tree,city_labels,label,exact=True)==(i,), "CT exact lookup differs")
    table=tuple(struct.iter_unpack("<I3s46s8s",rl)); groups=[]; seen=set()
    pos=base=prefixes=0
    for owner,_,ptr in rows:
        require(ptr==pos and ptr+12<=len(rt), "orphan or redirected CL → RT root")
        first,last,count=struct.unpack_from("<3I",rt,pos)
        end=pos+12+count*14
        require(first==base and first<=last<len(table) and count>0 and end<=len(rt),
                "RT inclusive RL span or byte extent differs")
        group=[]
        for rd,pad,name,tail in table[first:last+1]:
            text=s.text_slot(name)
            require(rd<len(src.names) and rd not in seen and owner==src.city_of_rd[rd] and
                    text==src.names[rd] and not any(pad+tail), "RL outside exact owner or name")
            seen.add(rd)
            group.append((text,rd))
        words,refs=map(tuple,zip(*group,strict=True))
        require(tuple(sorted(set(words)))==words, "duplicate RL term")
        tree=s.trie_read(rt[pos+12:end],words)
        for i, word in enumerate(words):
            require(s.lookup(tree,words,word,exact=True)==(i,), "RT exact lookup differs")
        for pre in {word[:i] for word in words for i in range(1,len(word)+1)}:
            a=bisect_left(words,pre); b=bisect_left(words,pre+b"\xff")
            require(s.lookup(tree,words,pre,exact=False)==tuple(range(a,b)), "RT prefix window differs")
            prefixes+=1
        pos,base=end,last+1
        groups.append((words,refs,tree))
    require(pos==len(rt) and base==len(table) and len(seen)==len(src.names),"unowned search rows")
    skipped=sorted(set(range(len(src.cities)))-set(expected_order))
    for i in skipped:
        require(not s.lookup(city_tree,city_labels,src.cities[i],exact=True), "unowned CTY got CL root")
    receipt=dict(schema="omega021-indexed-search-v1",status=HOLD,edition_sha256=road["edition_sha256"],
        revision_sha256=road["revision_sha256"],input_sha256=src.inputs,files=physical,
        cty_total=len(src.cities),search_domains=len(rows),cty_without_search_root=skipped,
        rt_exact_lookups=len(seen),rt_prefix_lookups=prefixes,
        physical_named_S7=sum(map(len,src.heads_by_rd)),rt_groups=len(rows),
        provider="indexed exact named host wire reader, not native open",iso_created=False,accepted_gates=[])
    return s.Search(road["edition_sha256"],road["revision_sha256"],src,city_labels,expected_order,
                    city_tree,tuple(groups),logical,receipt)


def _plan(d,spec):
    p,_,_,_=modules()
    g,_,towns,owners,fit,_=d
    corners,held=p._corners(spec["corners"],g)
    pdx=p._pd_intent(spec,towns,owners,g,fit)
    return corners,held,pdx


def compile_profile_resources(repo16,road,spec):
    """Compile actual held ordinary resources; re-open before returning bytes."""
    p,_,writer,_=modules()
    d=domain(road,spec)
    g,_,towns,_,_,common=d
    expected,held,pdx=_plan(d,spec)
    logical=logical_names(road,d)
    wires={k:(v if k=="RD" else writer.wrap_zip1(v)) for k,v in logical.items()}
    src,_=read_names(road,d,wires)
    wires.update(search_wires(src))
    if pdx:
        wires["PDX"]=p._pdx_bytes(repo16,pdx,towns,common,spec["bounds"])
    if not held:
        wires.update(p._corner_bytes(g,expected,common))
    return wires,_verify(road,spec,wires,d,(expected,held,pdx))[1]


def verify_profile_resources(road,spec,wires):
    """Decode all required members against trusted readback of exact MP0."""
    d=domain(road,spec)
    return _verify(road,spec,wires,d,_plan(d,spec))


def _verify(road,spec,wires,d,plan):
    p,s,_,_=modules()
    r=s.legacy()
    g,idx,towns,owners,fit,common=d
    expected,held,prep=plan
    require(set(wires)==NAMES|SEARCH|({"PDX"} if prep else set())|(CORNERS if not held else set()),
            "wire claims unsupported or incomplete role combination")
    src,logical=read_names(road,d,wires)
    search=read_search(road,src,wires)
    logical.update(search.logical)
    pdx=None
    if prep:
        raw,index=r.zip_read(wires["PDX"])
        r.unwrap("PDX",raw,common)
        pdx=r.pdx_body(raw,index,towns,g,g["street_names"])
        require(tuple(pdx["bounds"])==tuple(spec["bounds"]) and
                tuple(pdx["categories"])==tuple(row[0] for row in prep), "physical PDX catalogue changed")
        for code,title,pitch,grid,decks in prep:
            actual=pdx["categories"][code]
            require(actual[:4]==(title,1,len(decks[0]),tuple(pitch)+grid), "PDX selector metadata changed")
            for observed,expected_deck in zip(actual[4:],decks,strict=True):
                flat=tuple((block[0],row[:-1]) for block,rows in observed for row in rows)
                require(flat==expected_deck, "PDX primary/secondary independent plan changed")
        logical["PDX"]=raw
    corners=None
    if not held:
        logical.update({k:s.unpack_physical(wires[k])[0] for k in CORNERS})
        counts={k:r.unwrap(k,logical[k],common) for k in CORNERS}
        corners=r.corners(logical,counts,g,g["street_names"],g["extents"])
        require(corners==expected,"directional IL witness differs")
    role_status={k:("LAB_READ_BACK" if k in wires else
                    p.ZONE_HOLD if k=="ZONE.CFG" else
                    "SEPARATE_MP0_OR_FEA_RECIPE" if k in ("MP0","FEA") else
                    "HELD_NO_EXPLICIT_OWNER_DOMAIN" if k in CORNERS else
                    "HELD_NO_INDEPENDENT_CATALOGUES")
                 for k in sorted(ROLES-{"TYP"})}
    receipt=dict(schema=SCHEMA,status=HOLD,source_sha256=road["source_sha256"],
        configuration_sha256=sha(canonical(spec)),edition_sha256=road["edition_sha256"],
        revision_sha256=road["revision_sha256"],container_sha256=road.get("container_sha256"),
        parcels=len(g["pages"]),parcel_limit=MAX_PARCELS,
        files={k:dict(bytes=len(raw),sha256=sha(raw),logical_sha256=sha(logical[k]))
               for k,raw in sorted(wires.items())},
        cartographic_roles_emitted=len(set(wires)-{"TYP"}),companion_typ="LAB_READ_BACK",role_status=role_status,
        search=search.receipt,named_road_count=len(g["street_names"]),s8_claims=len(fit),
        pdx_rows=pdx["rows"] if pdx else [0,0],iof_held_rd_ordinals=list(held),
        explicit_ildirections=sum(map(len,(corners or {}).values())),
        cty_duplicate_display_domains=sum(len(v)>1 for v in idx.by_name.values()),
        street_duplicate_display_domains=sum(len(v)>1 for v in idx.street_names.values()),
        real_address_claims=0,physical_zone_written=False,live_oem_open=False,
        native_navigation=False,installed=False,iso_created=False,accepted_gates=[])
    return {**g,"cities":towns,"city_of_rd":dict(enumerate(owners)),"logical":logical,
            "edition_sha256":road["edition_sha256"],"revision_sha256":road["revision_sha256"],
            "common_prefix":common,"pdx":pdx,"corners":corners,"search":search},receipt


def names_view(road,spec,wires):
    """Checked public view for FEA/name/route consumers; no OEM session claim."""
    d=domain(road,spec)
    g,_,towns,owners,_,common=d
    _,logical=read_names(road,d,wires)
    return {**g,"cities":towns,"city_of_rd":dict(enumerate(owners)),"logical":logical,
            "edition_sha256":road["edition_sha256"],"revision_sha256":road["revision_sha256"],
            "common_prefix":common}


def _b36(n):
    s=""
    while n:
        n,i=divmod(n,36)
        s="0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[i]+s
    return s or "0"


def terrace_spec(road,parcels,variant="terrace",*,address_numbers=None):
    """Source-side civic declaration for the reviewed synthetic Terrace family.

    Number, source endpoints, location and direction are not inferred from S8.
    These independent expectations must match the decoder's exact witness.
    For <=16 parcels the default civic intent and wire bytes match O19.
    """
    p,_,_,_=modules()
    require(type(parcels) is int and 2<=parcels<=MAX_PARCELS and len(road["pages"])==parcels and
            variant in ("terrace","switchback"), "not a qualified synthetic civic profile")
    numbers={"START_DOOR":20,"END_DOOR":42} if address_numbers is None else address_numbers
    require(type(numbers) is dict and numbers.keys()=={"START_DOOR","END_DOOR"} and
            all(type(n) is int and 0<n<262144 for n in numbers.values()), "bad fictional test address numbers")
    up={"CAP","OVERLOOK","GALLERY"}
    names=("APPROACH","ARC","CAP","DIRECT","GALLERY","LINK","OVERLOOK","RETURN")
    z=2 if variant=="terrace" else -2
    source_nodes={"N2T":[2080,0,0],"N2U":[2160,0,0],"N2V":[2095,80 if z>0 else -80,0],
                  "N2Y":[2080,0,z],"N2Z":[2140,170,z],"N30":[2030,170,z]}
    directions=(("APPROACH","ARC","N2T"),("APPROACH","DIRECT","N2T"),
        ("ARC","APPROACH","N2T"),("ARC","RETURN","N2V"),("DIRECT","ARC","N2T"),
        ("DIRECT","RETURN","N2U"),("LINK","DIRECT","N2U"),("LINK","RETURN","N2U"),
        ("RETURN","ARC","N2V"),("RETURN","LINK","N2U"),("GALLERY","OVERLOOK","N2Y"),
        ("GALLERY","CAP","N30"),("OVERLOOK","GALLERY","N2Y"),("OVERLOOK","CAP","N2Z"),
        ("CAP","GALLERY","N30"),("CAP","OVERLOOK","N2Z"))
    corners=[dict(owner="LAB_"+a,target="LAB_"+b,node=node,typed_xyz=source_nodes[node],
                  evidence="TERRACE_REVIEWED_CORNER_"+str(i)) for i,(a,b,node) in enumerate(directions)]
    addr=[]
    for i,claim in enumerate(sorted(numbers)):
        ending=(claim=="END_DOOR")
        j=parcels-1 if ending else 0
        x=2000+240*j
        way=1001+100*j+int(ending)
        node=100+10*j+int(ending)
        left=x+80*int(ending)
        n=numbers[claim]
        addr.append(dict(claim=claim,locality="GROUND",street="LAB_DIRECT" if ending else "LAB_APPROACH",
                         number=str(n),side=0,position=4,part=f"P{j:02d}",edge="W"+_b36(way)+"_S0",
                         xy=[left+40,0],doorway_xy=[left+40,10],
                         endpoints=[["N"+_b36(node),[left,0,0]],["N"+_b36(node+1),[left+80,0,0]]],
                         parity="ODD" if n%2 else "EVEN",access="EXPLICIT_FICTIONAL_VEHICLE_APPROACH",
                         evidence={k:f"FIXTURE_{j}_{i}" for j,k in enumerate(("address","vehicle_access","approach"))}))
    return dict(schema=p.SCHEMA,scope=p.SCOPE,source_sha256=road["source_sha256"],
                localities=[dict(id="GROUND",name="TERRACE LAB",wire_label="GROUND TERRACE LAB"),
                            dict(id="UP",name="TERRACE LAB",wire_label="UPPER TERRACE LAB")],
                streets=[dict(id="LAB_"+n,locality="UP" if n in up else "GROUND",
                              name=n,wire_label="LAB "+n) for n in names],
                addresses=addr,corners=corners,bounds=[1950,-250,max(6100,2200+240*(parcels-1)),600],
                catalogs=[dict(code=9170,name="TERRACE CIVIC LAB",pitch=[250,200],
                               primary=[["START_DOOR",1,1],["END_DOOR",2,1]],
                               secondary=[["END_DOOR",4,2],["START_DOOR",3,3]])])


def corner_coverage(road,spec):
    """Distinguish topological candidates from separately authored directions."""
    p,_,_,_=modules()
    g=domain(road,spec)[0]
    declared,held=p._corners(spec["corners"],g)
    neighbors={i:set() for i in g["street_ids"]}
    for head in g["heads"].values():
        for i in head["rd"]:
            neighbors[i].update(head["rd"]-{i})
    why={}
    for i in g["street_ids"]:
        if i in held:
            why[g["street_ids"][i]]=dict(
                typed_neighbor_candidates=len(neighbors[i]),explicit_directions=len(declared[i]),
                reason="NO_TWO_DISTINCT_TYPED_NEIGHBORS" if len(neighbors[i])<2 else
                       "NO_TWO_EXPLICIT_DIRECTIONS" if len(declared[i])<2 else "ABOVE_EXPLICIT_PROFILE_BOUND")
    return dict(iof_il_emitted=not held, owners_held=why, graph_adjacency_is_civic_evidence=False,
                implicit_selection_proven=False)
