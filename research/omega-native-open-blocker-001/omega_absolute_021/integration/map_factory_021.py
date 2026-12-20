#!/usr/bin/env python3
"""MAP FACTORY v1.2 LAB: held synthetic generations, never installable maps."""
from __future__ import annotations

from argparse import ArgumentParser
from contextlib import ExitStack
from dataclasses import dataclass, replace
from importlib import import_module
from pathlib import Path
import re
import struct
import subprocess
import sys
import zlib

VERSION = "1.2.0-LAB"
SCHEMA = "omega021-map-factory-v1.2-lab"
BASE20 = "4789125977a83f0e11e2693dffc0403a06fe910f"
TREE = Path("research/omega-native-open-blocker-001")
HERE = Path(__file__).resolve().parent
LEGACY = ("classic", "bridges", *(f"{x}-{n}" for x in ("terrace", "switchback") for n in (2, 3, 4)))
SIZES = (12, 32, 64, 96)
DOMAINS = ("roads", "addresses", "admin", "poi", "graphics", "region")
ROUTE = "ROUTE-CONTROL-021.json"
PACK = "PACK-INPUTS-021.json"
FINAL = "MAP-FACTORY-V1-LAB.json"
BINDING = "MP0-BINDING-021.json"
MP0 = "MP0.NON_DRIVABLE.mp0lab"
ROLE_SCOPE = "authored-fictional-not-for-driving"
RAW_LIMIT = 2_000_000
CLAIM = re.compile(r"[A-Z][A-Z0-9_]{0,47}\Z")

def need(ok, detail):
    if not ok:
        raise ValueError(detail)

def local(name, parent):
    if str(parent) not in sys.path:
        sys.path.append(str(parent))
    mod = import_module(name)
    need(Path(mod.__file__).resolve() == parent / (name + ".py"), "unexpected recipe module: " + name)
    return mod

@dataclass(frozen=True)
class Context:
    base20: Path
    previous: object
    legacy: tuple

    @property
    def old(self):
        return self.legacy[0]

    @property
    def history(self):
        return self.legacy[1]

    @property
    def wire(self):
        return self.history[3]

def context(base20, base19, base18, base17, base16):
    base20 = Path(base20).resolve(strict=True)
    git = ("git","--no-replace-objects","-C",str(base20))
    need(subprocess.check_output((*git,"rev-parse","HEAD"),text=True,timeout=15).strip() == BASE20,
         "exact OMEGA 020 checkout required")
    subprocess.run((*git,"diff","--quiet","HEAD","--"),check=True,timeout=30)
    prior = local("map_factory_020", base20 / TREE / "omega_absolute_020/integration")
    old, historical = prior.context(base19, base18, base17, base16)
    need(Path(prior.switchback.__file__).resolve() == Path(prior.__file__).with_name("atlas_grid_020.py"),
         "unexpected historical renderer")
    return Context(base20, prior, (old, historical))

def lanes():
    return (local("scale_021", HERE.parent / "road"),
            local("resource_factory_021", HERE.parent / "resources"),
            local("route_scale_021", HERE.parent / "navigation"))

def read_inputs(ctx, root):
    from lab_build_018 import checkdir, read
    root = Path(root)
    checkdir(root)
    need({p.name for p in root.iterdir()} == {n + ".json" for n in DOMAINS},
         "expected six exact LAB source domains")
    raw = {n: read(root / (n + ".json"), RAW_LIMIT) for n in DOMAINS}
    return raw, region(ctx, raw["region"])

def region(ctx, raw):
    d = ctx.wire.parse(raw)
    if not isinstance(d, dict) or d.get("recipe") != "scaled-021":
        v = ctx.old.profile(raw, ctx.wire)
        need(v["id"] in LEGACY, "v1.2 historical compatibility is scoped to eight exact profile identifiers")
        return v
    need(set(d) == {"schema", "version", "scope", "id", "recipe", "start", "target"}
         and d["schema"] == SCHEMA and type(d["version"]) is int and d["version"] == 1 and d["scope"] == ROLE_SCOPE
         and d["id"] in {f"scale-{n}" for n in SIZES}
         and all(type(d[k]) is str and CLAIM.fullmatch(d[k]) for k in ("start","target"))
         and d["start"] != d["target"], "malformed scaled fictional profile")
    return d

def scaled_inputs(ctx, doc):
    from source_domains_018 import graphic_policy
    t = ctx.wire
    p = region(ctx, doc["region"])
    roads = t.parse(doc["roads"])
    need(type(roads) is dict and set(roads) == {"mode", "variant", "parcels"}
         and roads["mode"] == "synthetic-021" and roads["variant"] == "terrace"
         and type(roads["parcels"]) is int and p["id"] == f"scale-{roads['parcels']}",
         "scale profile does not match fictional road declaration")
    addr = t.parse(doc["addresses"])
    numbers = addr.get("address_numbers") if isinstance(addr, dict) else None
    need(type(addr) is dict and set(addr) == {"scope", "address_numbers"} and addr["scope"] == ROLE_SCOPE
         and type(numbers) is dict and set(numbers) == {"START_DOOR", "END_DOOR"}
         and set(numbers) == {p["start"], p["target"]}
         and all(type(n) is int and 0 < n <= 65535 for n in numbers.values()),
         "two explicit existing fictional S8 claim numbers required")
    admin, poi = (t.parse(doc[k]) for k in ("admin", "poi"))
    need(admin == {"scope": ROLE_SCOPE, "attestation": "scaled-fixture-021"},
         "unattested administrative domain")
    need(type(poi) is dict and set(poi) <= {"scope", "attestation", "catalogs"}
         and all(poi.get(k) == v for k,v in {"scope": ROLE_SCOPE, "attestation": "typed-s8-fixture"}.items()),
         "unattested POI domain")
    graphic_policy(t.parse(doc["graphics"]))
    return p, roads, numbers, poi

def seed(ctx, directory, template, parcels=None):
    from source_domains_018 import PROFILE
    from lab_build_018 import checkdir, fresh, write
    if template != "scale":
        return ctx.old.init_inputs(ctx.history, directory, template, parcels)
    n = 12 if parcels is None else parcels
    need(n in SIZES, "scale fixture parcel count must be 12, 32, 64 or 96")
    directory = Path(directory)
    checkdir(directory.parent)
    fresh(directory)
    profile = dict(schema=SCHEMA, version=1, scope=ROLE_SCOPE, id=f"scale-{n}", recipe="scaled-021",
                   start="START_DOOR", target="END_DOOR")
    documents = {"roads": dict(mode="synthetic-021", variant="terrace", parcels=n),
                 "addresses": dict(scope=ROLE_SCOPE, address_numbers={"START_DOOR": 20, "END_DOOR": 42}),
                 "admin": dict(scope=ROLE_SCOPE, attestation="scaled-fixture-021"),
                 "poi": dict(scope=ROLE_SCOPE, attestation="typed-s8-fixture"),
                 "graphics": dict(scope=PROFILE, label_policy="full-name"), "region": profile}
    encoded = {k: ctx.wire.encode(v) for k,v in documents.items()}
    scaled_inputs(ctx, encoded)
    directory.mkdir(mode=0o700)
    for k,v in encoded.items():
        write(directory / (k + ".json"), v)
    return profile

def previous_summary(ctx, members, raw):
    t = ctx.wire
    r = region(ctx, raw)
    files = ctx.previous.assemble(ctx.legacy, members, r, raw)
    result = t.parse(files[FINAL])
    result.update(schema=SCHEMA, version=VERSION, factory_base_020=BASE20,
                  compatibility="all laboratory members retained; no OEM acceptance")
    return {**files, FINAL:t.encode(result)}

def road_open(ctx, compiler, files):
    need(set(files) == {MP0, BINDING}, "scaled MP0 must have one exact container and binding")
    return compiler.read(ctx.base20, files[MP0], ctx.wire.parse(files[BINDING]))

def source_bundle(v):
    return {k + ".json": v[k]["INPUT.json"] for k in DOMAINS}

def resource_spec(mod, road, poi):
    spec = mod.terrace_spec(road,len(road["pages"]),"terrace",
                            address_numbers={x["claim"]:x["number"] for x in road["addresses"]})
    return {**spec, "catalogs": poi["catalogs"]} if "catalogs" in poi else spec

def names_open(ctx, resources, road, files):
    required = {ctx.old.pack_filename(k) for k in ("RD","CTY","TYP")}
    need(set(files) == required, "incomplete scale civic names")
    return resources.names_view(road,resource_spec(resources,road,{}),
                                {r:files[ctx.old.pack_filename(r)] for r in ("RD","CTY","TYP")})

def resource_open(ctx, resources, road, materials, poi, *, certify):
    t = ctx.wire
    log = t.parse(materials[PACK])
    need(type(log) is dict and set(log) == {"members", "receipt"}, "bad physical resource certificate")
    roles = log["members"]
    supported = (set(t.FORMAL) - {"MP0", "FEA", "ZONE.CFG"}) | {"TYP"}
    need(type(roles) is list and roles == sorted(set(roles)) and set(roles) <= supported
         and set(materials) == {PACK, *(ctx.old.pack_filename(k) for k in roles)},
         "resource physical inventory differs from declared scope")
    wires = {r:materials[ctx.old.pack_filename(r)] for r in roles}
    spec = resource_spec(resources, road, poi)
    names = resources.names_view(road, spec, wires)
    if certify:
        decoded, receipt = resources.verify_profile_resources(road, spec, wires)
        need(t.encode(receipt) == t.encode(log["receipt"]), "resource certificate differs from independent byte readback")
    return names, wires, log["receipt"]

def diag_routes(ctx, nav, roads, raw):
    t = ctx.wire
    p = region(ctx, raw)
    rows = {}
    for k, road in roads.items():
        g = nav.RouteGraph(road)
        q, w = p["start"], p["target"]
        found = [g.route(q, w), g.route(w, q)]
        for result in found:
            need(all(result[f] == road[f] for f in ("revision_sha256", "edition_sha256", "container_sha256")),
                 "route not bound to exact disabled MP0")
        rows[k] = found
    def logical(q):
        cols = ("logical_edge", "direction_side", "typed_departure", "typed_arrival",
                "first_offset", "last_offset", "stored_full_edge_units", "clipped_piece_units")
        return q["status"], q["clipped_stored_metric_units"], None if q["rows"] is None else [[x[f] for f in cols] for x in q["rows"]]
    need([logical(q) for q in rows["a"]] == [logical(q) for q in rows["b"]],
         "physical layout changed exact synthetic route")
    return {ROUTE:t.encode(dict(schema="omega021-held-route-control-v1", status=t.SCOPE, 
                    native_route=False, final_oem_cost=None, estimated_time=None, layouts=rows))}

def render_route(ctx, roads, route, scenes):
    """Independent contiguous held route overlay on O17 FEA, not a device display."""
    from fractions import Fraction
    from route_render_019 import one_view, viewpoints
    from scene_read_017 import FEA_NAME, read_fea
    t = ctx.wire
    run = t.parse(route[ROUTE])
    output = {}
    views = {}
    for lay in t.LAYOUTS:
        road = roads[lay]
        summary, lineage, members = scenes[lay]
        q = run["layouts"][lay][0]
        rows = q["rows"]
        if not rows:
            views[lay] = {"status":q["status"], "frames":[]}
            continue
        features, _ = read_fea(members[FEA_NAME])
        indexed = {i["edge"]: set(i["physical_s5_keys"]) for i in lineage["features"] if i["wire"][3] == 190}
        owners = {x["s5_key"]:x for x in road["owners"]}
        by_claim = {x["claim"]:x for x in road["addresses"]}
        strokes = []
        clipped = 0
        for row in rows:
            key = row["physical_s5"]
            peer = road["peers"].get(key)
            o = owners[key]
            need(o["edge"] == row["logical_edge"] and o["rd"] == row["rd"]
                 and row["reciprocal_physical_s5"] == peer and key in indexed[o["edge"]]
                 and (peer is None or peer in indexed[o["edge"]]), "route FEA lineage mismatch")
            left, right = [v["typed_xyz"] for v in o["ends"]]
            start, end = row["first_offset"], row["last_offset"]
            m = o["metric"]
            need(0 <= min(start,end) < max(start,end) <= m and row["stored_full_edge_units"] == m
                 and abs(start-end) == row["clipped_piece_units"], "invalid stored-metric overlay clipping")
            def xy(offset):
                return tuple(round(Fraction(x*m + (y-x)*offset, m)) for x,y in zip(left[:2], right[:2], strict=True))
            strokes.append((xy(start),xy(end)))
            clipped += abs(start-end)
        need(clipped == q["clipped_stored_metric_units"]
             and all(a[1] == b[0] for a,b in zip(strokes,strokes[1:]))
             and strokes[0][0] == tuple(by_claim[q["source"]["claim"]]["xy"])
             and strokes[-1][1] == tuple(by_claim[q["target"]["claim"]]["xy"]),
             "route frame endpoints disagree with exact S8 road positions")
        frames = []
        for view in viewpoints(summary):
            pixels, proof = one_view(features, strokes, view)
            tag = view[0]
            if tag == "BASE":
                need(proof["route_pixels"] and proof["endpoint_marker_pixels"], "base camera misses route")
            if tag == "OFF":
                need(proof["base_image_sha256"] == proof["overlay_sha256"], "offscreen route moved diagnostics")
            fn = f"SCALED-ROUTE-{lay.upper()}-{tag}.NON_DRIVABLE.png"
            output[fn] = pixels
            frames.append({**proof, "file":fn})
        views[lay] = {"status":q["status"], "frames":frames, "clipped_stored_metric_units":clipped}
    need(all(output[f.replace("-A-", "-B-")] == raw for f,raw in output.items() if "-A-" in f),
         "physical layout changed visible route diagnostic")
    return {**output,"ROUTE-DIAGNOSTIC-021.json":t.encode(dict(status=t.SCOPE,
                   live_atlas=False, route_sha256=t.sha(route[ROUTE]), views=views))}

def read_scenes(ctx, roads, names, members):
    graphics = ctx.history[4]
    return {k:(*graphics.verify(roads[k], names[k], members[f"fea-{k}"]), members[f"fea-{k}"])
            for k in roads}

def assemble_scaled(ctx, modules, members):
    t = ctx.wire
    scale, res, nav = modules
    res.configure(ctx.base20)
    from scene_read_017 import FEA_NAME
    from source_domains_018 import graphic_policy
    evidence = members["source-input"]
    need(set(evidence) == {k + ".json" for k in DOMAINS}, "incomplete exact scaled input evidence")
    doc = {k:evidence[k + ".json"] for k in DOMAINS}
    p, declarations, address_numbers, poi = scaled_inputs(ctx, doc)
    names, roles, roads, packs = {}, {}, {}, {}
    for k in t.LAYOUTS:
        road = roads[k] = road_open(ctx, scale, members[f"mp0-{k}"])
        need(road["layout"] == k.upper() and len(road["pages"]) == declarations["parcels"]
             and {q["claim"]:q["number"] for q in road["addresses"]} == address_numbers
             and road["source_declarations"] == scale.provenance(ctx.base20,
                 declarations["parcels"], variant=declarations["variant"], address_numbers=address_numbers)[3],
             "physical MP0 readback does not match exact declared fictional sources")
        names[k], wires, packs[k] = resource_open(ctx, res, road, members[f"pack-{k}"], poi, certify=True)
        separated = members[f"names-{k}"]
        need({ctx.old.pack_filename(r):wires[r] for r in ("RD","CTY","TYP")} == separated
             and names_open(ctx,res,road,separated)["street_names"] == names[k]["street_names"],
             "independently cached FEA names differ from exact resource pack")
        roles[k] = {r:{"bytes":len(v),"sha256":t.sha(v)} for r,v in wires.items()}
    a,b = (roads[k] for k in t.LAYOUTS)
    need(a["edition_sha256"] != b["edition_sha256"] and a["container_sha256"] != b["container_sha256"]
         and a["metrics"] == b["metrics"] and a["source_coverage"] == b["source_coverage"]
         and ctx.old.semantic(a) == ctx.old.semantic(b) and names["a"]["street_names"] == names["b"]["street_names"],
         "physical editions not semantically identical distinct graphs")
    ctx.old.check_mixed(lambda:resource_open(ctx,res,b,members["pack-a"],poi,certify=True), need)
    ctx.old.check_mixed(lambda:ctx.history[4].verify(b,names["b"],members["fea-a"]), need)
    F = local("atlas_scaled_021", HERE)
    scenes = {k:(*F.verify(ctx.history[2],roads[k],names[k],t.parse(doc["graphics"]),members[f"fea-{k}"]),
                  members[f"fea-{k}"]) for k in roads}
    proof = {}
    for k,(scene,lineage,fs) in scenes.items():
        need(scene["label_policy"] == graphic_policy(t.parse(doc["graphics"])), "stale FEA label policy")
        roles[k]["MP0"] = dict(bytes=len(members[f"mp0-{k}"][MP0]),sha256=roads[k]["container_sha256"])
        roles[k]["FEA"] = dict(bytes=len(fs[FEA_NAME]),sha256=scene["wire_sha256"])
        proof[k] = dict(roles=roles[k], role_status={r:("LAB_READ_BACK" if r in roles[k] else
                     packs[k]["role_status"][r]) for r in t.FORMAL},
                     cartographic_roles_read_back=len(set(roles[k]) & set(t.FORMAL)),
                     companion_typ_read_back="TYP" in roles[k],
                     parcel_count=len(roads[k]["pages"]), physical_s5=len(roads[k]["owners"]),
                     exact_s8=len(roads[k]["addresses"]), scene=scene, resource_readback=packs[k],
                     edition_sha256=roads[k]["edition_sha256"],
                     blocked_source_records=ctx.old.blocks(roads[k]))
    ap,bp = (scenes[k][0] for k in t.LAYOUTS)
    need(ap["wire_sha256"] == bp["wire_sha256"] and
         [f["sha256"] for f in ap["frames"]] == [f["sha256"] for f in bp["frames"]],
         "different FEA or camera bytes after physical remap")
    paired = zip(scenes["a"][1]["features"], scenes["b"][1]["features"], strict=True)
    moved = sum(a["physical_s5_keys"] != b["physical_s5_keys"] for a,b in paired)
    need(moved > 0, "physical editions did not exercise FEA rebinding")
    routes = diag_routes(ctx, nav, roads, doc["region"])
    need(routes == members["route"], "route receipt differs from exact MP0 recomputation")
    overlay = render_route(ctx, roads, routes, scenes)
    need(overlay == members["overlay"], "route diagnostic not reproducible from exact path/FEA")
    raw_matrix, matrix = ctx.old.acceptance(ctx.history[0], t)
    return {FINAL:t.encode(dict(schema=SCHEMA, version=VERSION, status=t.SCOPE, profile=p, profiles=proof,
                 factory_base_020=BASE20, roles=list(t.FORMAL), matrix=matrix, live_oem=False,
                 live_atlas=False, route_calculation=False, release=False, iso_created=False,
                 native_gates_promoted=[], mixed_editions_refused=True, remapped_fea_rows=moved,
                 route_control_sha256=t.sha(routes[ROUTE]), runtime_blockers=t.FRONTIER,
                 compiler_scope="independently reopened synthetic lab only")),
            ctx.old.VERIFY:raw_matrix, "REGION.json":doc["region"]}

def recipes(ctx, profile):
    from lab_build_018 import Recipe
    t = ctx.wire
    if profile["recipe"] != "scaled-021":
        old, capture = ctx.previous.recipes(ctx.legacy, profile)
        capture[Path(__file__)] = t.read(Path(__file__), 1_000_000)
        out = []
        for r in old:
            if r.name == "factory":
                r = replace(r, source={**r.source,"021/integration/map_factory_021.py":capture[Path(__file__)]},
                            compile=lambda v:previous_summary(ctx,v,v["region"]["INPUT.json"]))
            out.append(r)
        return out, capture

    scale, res, nav = modules = lanes()
    res.configure(ctx.base20)
    history18, history17, base16, _, graphics = ctx.history
    inherited, capture = ctx.previous.recipes(ctx.legacy, {**profile,"recipe":"regional-019"})
    prior = {r.name:r.source for r in inherited}
    extras = {}
    def src(paths):
        for label, p in paths.items():
            p = Path(p)
            if p not in capture:
                capture[p] = t.read(p, 1_000_000)
            extras[label] = capture[p]
        return {k:extras[k] for k in paths}
    own = src({"021/integration/map_factory_021.py":Path(__file__)})
    rd = src({"021/road/scale_021.py":Path(scale.__file__),
              **{"scale-dep/" + Path(p).relative_to(ctx.base20).as_posix():Path(p)
                 for p in scale.recipe_files(ctx.base20) if Path(p).is_relative_to(ctx.base20)}})
    rs = src({"021/resources/resource_factory_021.py":Path(res.__file__),
              "021/resources/named_wire_021.py":Path(res.__file__).with_name("named_wire_021.py"),
              **{"020/base/" + rel + "/" + name + ".py":ctx.base20 / TREE / rel / (name + ".py")
                 for rel, names in res.TYPED_DIRS for name in names}})
    nv = src({"021/navigation/route_scale_021.py":Path(nav.__file__)})
    ga = src({"021/integration/atlas_scaled_021.py":HERE/"atlas_scaled_021.py",
              "020/atlas_grid_020.py":Path(ctx.previous.switchback.__file__)})
    F = local("atlas_scaled_021", HERE)
    ways = [Recipe("source-input",DOMAINS,own,source_bundle)]
    for k in t.LAYOUTS:
        mp,nm,pk,fe = (f"{x}-{k}" for x in ("mp0","names","pack","fea"))

        def mkmp(v, k=k):
            doc = t.parse(v["roads"]["INPUT.json"])
            addr = t.parse(v["addresses"]["INPUT.json"])
            need(doc["mode"] == "synthetic-021" and addr["scope"] == ROLE_SCOPE, "missing review scope")
            blob, binding, _ = scale.build(ctx.base20, doc["parcels"], layout=k.upper(), variant=doc["variant"],
                                           address_numbers=addr["address_numbers"])
            return {MP0:blob,BINDING:t.encode(binding)}

        def mknames(v, mp=mp):
            road = road_open(ctx,scale,v[mp])
            spec = resource_spec(res,road,{})
            names = res.logical_names(road,res.domain(road,spec))
            writer = res.modules()[2]
            held = {ctx.old.pack_filename(k):(b if k == "RD" else writer.wrap_zip1(b)) for k,b in names.items()}
            names_open(ctx,res,road,held)
            return held

        def mkp(v, mp=mp, nm=nm):
            road = road_open(ctx,scale,v[mp])
            spec = resource_spec(res,road,t.parse(v["poi"]["INPUT.json"]))
            wires,receipt = res.compile_profile_resources(base16,road,spec)
            need("ZONE.CFG" not in wires, "no supported author ZONE.CFG")
            need(v[nm] == {ctx.old.pack_filename(k):wires[k] for k in ("RD","CTY","TYP")},
                 "POI input changed the independently compiled civic names")
            return {**{ctx.old.pack_filename(r):b for r,b in wires.items()},
                    PACK:t.encode(dict(members=sorted(wires), receipt=receipt))}

        def mkfea(v, mp=mp, nm=nm):
            road = road_open(ctx,scale,v[mp])
            names = names_open(ctx,res,road,v[nm])
            return F.render(base16,road,names,t.parse(v["graphics"]["INPUT.json"]))

        ways.extend((Recipe(mp,("roads","addresses"),{**own,**prior[mp],**rd},mkmp),
                     Recipe(nm,(mp,"admin"),{**own,**prior[pk],**rs},mknames),
                     Recipe(pk,(mp,nm,"poi"),{**own,**prior[pk],**rs},mkp),
                     Recipe(fe,(mp,nm,"graphics"),{**own,**prior[fe],**rs,**ga},mkfea)))

    def makeroute(v):
        roads = {k:road_open(ctx,scale,v[f"mp0-{k}"]) for k in t.LAYOUTS}
        return diag_routes(ctx,nav,roads,v["region"]["INPUT.json"])

    def overlay(v):
        roads = {k:road_open(ctx,scale,v[f"mp0-{k}"]) for k in t.LAYOUTS}
        names = {k:names_open(ctx,res,roads[k],v[f"names-{k}"]) for k in t.LAYOUTS}
        return render_route(ctx,roads,v["route"],read_scenes(ctx,roads,names,v))

    ways.extend((
        Recipe("route",("mp0-a","mp0-b","region"),{**own,**prior["route"],**nv},makeroute),
        Recipe("overlay",("mp0-a","mp0-b","names-a","names-b","fea-a","fea-b","route"),
               {**own,**prior["overlay"],**ga},overlay),
        Recipe("factory",tuple(r.name for r in ways) + ("route","overlay"),
               {**own,**prior["factory"],**rd,**rs,**nv,**ga},lambda v:assemble_scaled(ctx,modules,v))))
    return ways, capture

def reopen(ctx, stages, manifest):
    from lab_build_018 import read_outputs
    t = ctx.wire
    groups = {k:read_outputs(stages/k,v["files"]) for k,v in manifest["stages"].items()
              if not k.startswith("geometry-")}
    raw = groups["factory"]["REGION.json"]
    need(manifest["status"] == t.SCOPE and manifest["inputs"]["region"] == t.sha(raw),
         "held profile provenance mismatch")
    p = region(ctx,raw)
    if p["recipe"] == "scaled-021":
        need({k:t.sha(groups["source-input"][k + ".json"]) for k in DOMAINS} == manifest["inputs"],
             "held source bytes do not match manifest")
        expected = assemble_scaled(ctx,lanes(),groups)
    else:
        expected = previous_summary(ctx,groups,raw)
    need(expected == groups["factory"], "factory summary changes on independent readback")
    return t.parse(expected[FINAL])

def build(ctx, inputs, store, *, reserve=1 << 20, fault=None):
    """Transactional public API. No outputs except an owned .NON_DRIVABLE store."""
    from store_019 import Store019
    t = ctx.wire
    p = region(ctx,inputs["region"])
    if p["recipe"] == "scaled-021":
        scaled_inputs(ctx,inputs)
    ways, captured = recipes(ctx,p)
    def verify(stage_dir, manifest):
        need(all(t.read(f,1_000_000) == value for f,value in captured.items()), "recipe bytes changed during transaction")
        reopen(ctx,stage_dir,manifest)
    return Store019(store,create=True).build(ways,inputs,["factory"],verify=verify,reserve=reserve,
                                             **({"fault":fault} if fault is not None else {}))

def compare(ctx, first, other, left=None, right=None, strict=False):
    t = ctx.wire
    with ExitStack() as stack:
        if first.root.samefile(other.root):
            need(not strict, "clean twins require two separate owned stores")
            x = stack.enter_context(first.view(left))
            key = right if right is not None else first.state()[0]
            y = (key,*first.checked(key))
        else:
            pairs = sorted(((first,left,"x"),(other,right,"y")),key=lambda q:q[0].root.as_posix())
            locked = {l:stack.enter_context(s.view(k)) for s,k,l in pairs}
            x,y = locked["x"],locked["y"]
        lx,ly = (reopen(ctx,q[1]/"stages",q[2]) for q in (x,y))
        a,b = (q[2]["stages"] for q in (x,y))
        same = x[0] == y[0] and x[2] == y[2] and lx == ly
        need(not strict or same, "clean twin generation differs")
        count = 0
        if same:
            for f in [Path("MANIFEST.json"), *(Path("stages")/k/n for k,s in a.items() for n in s["files"])]:
                raw = t.read(x[1]/f)
                need(raw == t.read(y[1]/f), "clean twin member bytes differ")
                count += len(raw)
        return {"status":t.SCOPE,"identical":same,"identical_bytes":count,"from":x[0],"to":y[0],
                "from_profile":lx["profile"]["id"],"to_profile":ly["profile"]["id"],
                "different_stages":sorted(k for k in set(a)&set(b) if a[k] != b[k]),
                "added_stages":sorted(set(b)-set(a)),"removed_stages":sorted(set(a)-set(b)),
                "before_files":1+sum(len(s["files"]) for s in a.values()),
                "after_files":1+sum(len(s["files"]) for s in b.values())}

def repair_cache(ctx, store, *, apply=False):
    """Drop only broken cache references. Never choose, remove or repair active bytes."""
    with store.locked(True):
        current,index = store.state()
        need(current is not None,"no active generation to protect")
        root,current_record = store.checked(current)
        reopen(ctx,root/"stages",current_record)
        known = {current:current_record}
        live, stale = {}, []
        for key,(generation,name) in sorted(index.items()):
            if generation not in known:
                try:
                    known[generation] = store.checked(generation)[1]
                except (OSError,ValueError,KeyError,TypeError,IndexError):
                    known[generation] = None
            record = known[generation]
            if record is not None and record["stages"].get(name,{}).get("key") == key:
                live[key] = [generation,name]
            else:
                stale.append({"key":key,"generation":generation,"stage":name})
        # Restore any still-valid applicable entries from the verified current snapshot.
        added = []
        for name,stage in sorted(current_record["stages"].items()):
            key = stage["key"]
            if key not in live:
                live[key] = [current,name]
                added.append(name)
        from lab_build_018 import MAX_CACHE
        need(len(live)<=MAX_CACHE, "cache limit; no pointer changed")
        if apply and live != index:
            store.publish_pointer(current,live)
        return {"status":ctx.wire.SCOPE,"current":current,"apply":apply,
                "cache_references_rejected":stale,"active_references_restored":added,
                "tree_members_changed":False,"active_generation_changed":False}

def cli(argv=None):
    p = ArgumentParser(description=__doc__)
    p.add_argument("--version", action="version",version=VERSION)
    for n in (20,19,18,17,16):
        p.add_argument(f"--base{n}",type=Path,required=True)
    tasks = p.add_subparsers(dest="task",required=True)
    a = tasks.add_parser("seed")
    a.add_argument("--inputs",type=Path,required=True)
    a.add_argument("--template",choices=("classic","bridges","terrace","switchback","scale"),required=True)
    a.add_argument("--parcels",type=int)
    for key in ("plan","build","verify","compare","recover","prune","repair-cache","diagnose","release-guard"):
        a = tasks.add_parser(key)
        if key in ("plan","build"):
            a.add_argument("--inputs",type=Path,required=True)
        if key in ("build","verify","compare","recover","prune","repair-cache"):
            a.add_argument("--store",type=Path,required=True)
        if key in ("verify","compare","prune"):
            a.add_argument("--generation",required=key=="prune")
        if key == "build":
            a.add_argument("--reserve-bytes",type=int,default=1 << 20)
        if key == "compare":
            a.add_argument("--other",type=Path,required=True)
            a.add_argument("--other-generation")
            a.add_argument("--strict-twins",action="store_true")
        if key in ("recover","prune","repair-cache"):
            a.add_argument("--apply",action="store_true")
    a = p.parse_args(argv)
    try:
        ctx = context(*(getattr(a,f"base{n}") for n in (20,19,18,17,16)))
        t = ctx.wire
        from lab_build_018 import plan
        from store_019 import Store019
        if a.task == "seed":
            data = seed(ctx,a.inputs,a.template,a.parcels)
        elif a.task in ("plan","build"):
            raw,profile = read_inputs(ctx,a.inputs)
            if a.task == "plan":
                if profile["recipe"] == "scaled-021":
                    scaled_inputs(ctx,raw)
                ways,_ = recipes(ctx,profile)
                order,_ = plan(ways,raw,["factory"])
                data = dict(version=VERSION,profile=profile,status=t.SCOPE,stages={s.name:sorted(s.deps) for s in order})
            else:
                data,_ = build(ctx,raw,a.store,reserve=a.reserve_bytes)
        elif a.task == "verify":
            with Store019(a.store).view(a.generation) as (k,path,m):
                data = dict(generation=k,result=reopen(ctx,path/"stages",m))
        elif a.task == "compare":
            data = compare(ctx,Store019(a.store),Store019(a.other),a.generation,a.other_generation,a.strict_twins)
        elif a.task == "recover":
            data = Store019(a.store).recover_staging(apply=a.apply)
        elif a.task == "prune":
            data = Store019(a.store).prune(a.generation,apply=a.apply)
        elif a.task == "repair-cache":
            data = repair_cache(ctx,Store019(a.store),apply=a.apply)
        else:
            data = dict(version=VERSION,status=t.SCOPE, runtime_blockers=t.FRONTIER,
                        compiler_scope="fictional LAB only",new_native_gates=[],installable_media_permitted=False)
        sys.stdout.buffer.write(t.encode(data))
        return 3 if a.task == "release-guard" else 0
    except (ValueError,OSError,TypeError,KeyError,IndexError,ImportError,AttributeError,struct.error,zlib.error,
            subprocess.SubprocessError) as exc:
        print("refused: "+str(exc),file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(cli())
