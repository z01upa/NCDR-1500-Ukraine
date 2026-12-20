#!/usr/bin/env python3
"""MAP FACTORY v1.1 LAB: exact fictional profiles, no installable media."""

from argparse import ArgumentParser
from contextlib import ExitStack
from dataclasses import replace
from importlib import import_module
from pathlib import Path
import struct
import subprocess
import sys
import zlib

import atlas_grid_020 as switchback

VERSION = "1.1.0-LAB"
SCHEMA = "omega020-map-factory-v1.1-lab"
BASE19 = "26a78bd6ee778a40bc06dcc0321feec9a4462370"
HERE = Path(__file__).resolve().parent
TREE = Path("research/omega-native-open-blocker-001")


def context(base19, base18, base17, base16):
    root = Path(base19).resolve(strict=True)
    git = ("git", "--no-replace-objects", "-C", str(root))
    if subprocess.check_output((*git, "rev-parse", "HEAD"), text=True,
                               timeout=15).strip() != BASE19:
        raise ValueError("v1.1 LAB needs exact OMEGA 019 checkout " + BASE19)
    subprocess.run((*git, "diff", "--quiet", "HEAD", "--"), check=True, timeout=30)
    p = root / TREE / "omega_absolute_019" / "integration"
    if str(p) not in sys.path:
        sys.path.append(str(p))
    old = import_module("map_factory_019")
    if Path(old.__file__).resolve() != p / "map_factory_019.py":
        raise ValueError("unexpected OMEGA 019 compiler import")
    return old, old.boot(base18, base17, base16)


def uses_phase(rg):
    return rg["recipe"] == "regional-019" and rg["id"] in {f"switchback-{n}" for n in range(2, 5)}


def assemble(env, all_members, region, raw):
    old, ctx = env
    _, _, base16, T, _ = ctx
    assembled = old.assemble(ctx, all_members, region, raw)
    master = T.parse(assembled[old.FINAL])
    master.update(schema=SCHEMA, version=VERSION, factory_base_019=BASE19)
    if uses_phase(region):
        opened = old.overlay_inputs(ctx, all_members, region, verify_pack=False)
        for lay, (road, names, scene, _) in opened.items():
            master["profiles"][lay][switchback.GRID_RECORD] = switchback.verify_grid(
                base16, road, names, scene, region["id"])
        T.require(master["profiles"]["a"][switchback.GRID_RECORD]
                  == master["profiles"]["b"][switchback.GRID_RECORD],
                  "different Switchback grid decisions")
    else:
        from scene_read_017 import PROOF_NAME
        T.require(all(switchback.GRID_RECORD not in T.parse(all_members[T.keyname("fea", l)][PROOF_NAME])
                      for l in T.LAYOUTS), "Switchback grid outside its attested profile")
    return {**assembled, old.FINAL: T.encode(master)}


def recipes(env, rg):
    from source_domains_018 import input_of

    old, ctx = env
    _, base17, base16, T, _ = ctx
    legacy, captured = old.recipes(ctx, rg)

    def source(*names):
        grabbed = {}
        for name in names:
            p = HERE / name
            captured[p] = T.read(p, 1_000_000)
            grabbed["020/integration/" + name] = captured[p]
        return grabbed

    factory_source = source("map_factory_020.py")
    phase = uses_phase(rg)
    if phase:
        factory_source.update(source("atlas_grid_020.py"))
    ways = []
    for stage in legacy:
        if phase and stage.name in {T.keyname("fea", lay) for lay in T.LAYOUTS}:
            lay = stage.name.rsplit("-", 1)[-1]
            mp, px = (T.keyname(key, lay) for key in ("mp0", "pack"))

            def render(v, mp=mp, px=px):
                current = old.profile(v["region"]["INPUT.json"], T)
                T.require(uses_phase(current) and input_of(v, "admin").get("reviewed_variant") == "switchback",
                          "phase policy is for an attested Switchback profile")
                road = T.rs.open_road(base17, v[mp])
                T.require(len(road["pages"]) == int(current["id"][-1]), "Switchback parcel scope mismatch")
                spec, wires, _ = old.pack_wires(v[px], T)
                names = old.resources_module().names_view(road, spec, wires)
                return switchback.render(base16, road, names, input_of(v, "graphics"), current["id"])

            stage = replace(stage, deps=(*stage.deps, "region", "admin"),
                            source={**stage.source, **factory_source}, compile=render)
        if stage.name == "factory":
            stage = replace(stage, source={**stage.source, **factory_source},
                            compile=lambda v: assemble(env, v, old.profile(v["region"]["INPUT.json"], T),
                                                       v["region"]["INPUT.json"]))
        ways.append(stage)
    return ways, captured


def reopen(env, stage_dir, manifest):
    from lab_build_018 import read_outputs
    old, ctx = env
    T = ctx[3]
    groups = {k: read_outputs(stage_dir / k, stage["files"])
              for k, stage in manifest["stages"].items() if not k.startswith("geometry-")}
    raw = groups["factory"]["REGION.json"]
    T.require(manifest["inputs"]["region"] == T.sha(raw), "profile does not match generation input")
    expected = assemble(env, groups, old.profile(raw, T), raw)
    T.require(expected == groups["factory"], "factory does not reopen from stored members")
    return T.parse(expected[old.FINAL])


def compare(env, first, other, left, right, strict):
    """Pin each generation while reopening and comparing its full actual inventory."""
    T = env[1][3]
    with ExitStack() as stack:
        if first.root.samefile(other.root):
            T.require(not strict, "independent clean twins require separate stores")
            x = stack.enter_context(first.view(left))
            key = right if right is not None else first.state()[0]
            y = (key, *first.checked(key))
        else:
            pairs = sorted(((first, left, "x"), (other, right, "y")), key=lambda q: q[0].root.as_posix())
            locked = {side: stack.enter_context(store.view(key)) for store, key, side in pairs}
            x, y = locked["x"], locked["y"]
        lhs = reopen(env, x[1] / "stages", x[2])
        rhs = reopen(env, y[1] / "stages", y[2])
        a, b = (s[2]["stages"] for s in (x, y))
        changed = sorted(k for k in set(a) & set(b) if a[k] != b[k])
        identical = x[0] == y[0] and x[2] == y[2] and lhs == rhs
        T.require(not strict or identical, "clean twin generation differs")
        total = 0
        if identical:
            members = [Path("MANIFEST.json"), *(Path("stages") / k / f
                        for k, stage in sorted(a.items()) for f in sorted(stage["files"]))]
            for file in members:
                raw = T.read(x[1] / file)
                T.require(raw == T.read(y[1] / file), "clean twins have different actual bytes")
                total += len(raw)
        return {"status": T.SCOPE, "identical": identical, "identical_bytes": total,
                "from": x[0], "to": y[0], "from_profile": lhs["profile"]["id"], "to_profile": rhs["profile"]["id"],
                "different_stages": changed, "added_stages": sorted(set(b) - set(a)),
                "removed_stages": sorted(set(a) - set(b)),
                "identical_stage_count": len(set(a) & set(b)) - len(changed),
                "before_files": 1 + sum(len(s["files"]) for s in a.values()),
                "after_files": 1 + sum(len(s["files"]) for s in b.values())}


def cli(argv=None):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    for n in (19, 18, 17, 16):
        parser.add_argument(f"--base{n}", type=Path, required=True)
    tasks = parser.add_subparsers(dest="task", required=True)
    a = tasks.add_parser("seed")
    a.add_argument("--inputs", type=Path, required=True)
    a.add_argument("--template", choices=("classic", "bridges", "terrace", "switchback"), required=True)
    a.add_argument("--parcels", type=int)
    for key in ("plan", "build", "verify", "compare", "recover", "prune", "diagnose", "release-guard"):
        a = tasks.add_parser(key)
        if key in ("plan", "build"):
            a.add_argument("--inputs", type=Path, required=True)
        if key in ("build", "verify", "compare", "recover", "prune"):
            a.add_argument("--store", type=Path, required=True)
        if key in ("verify", "compare", "prune"):
            a.add_argument("--generation", required=key == "prune")
        if key == "build":
            a.add_argument("--reserve-bytes", type=int, default=1 << 20)
        if key == "compare":
            a.add_argument("--other", type=Path, required=True)
            a.add_argument("--other-generation")
            a.add_argument("--strict-twins", action="store_true")
        if key in ("recover", "prune"):
            a.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    try:
        env = context(*(getattr(args, f"base{n}") for n in (19, 18, 17, 16)))
        old, ctx = env
        T = ctx[3]
        from lab_build_018 import plan
        from store_019 import Store019
        if args.task == "seed":
            data = old.init_inputs(ctx, args.inputs, args.template, args.parcels)
        elif args.task in ("plan", "build"):
            inputs, region = old.read_bundle(args.inputs, T)
            ways, captured = recipes(env, region)
            if args.task == "plan":
                order, _ = plan(ways, inputs, ["factory"])
                data = {"version": VERSION, "profile": region, "status": T.SCOPE,
                        "stages": {s.name: sorted(s.deps) for s in order}}
            else:
                def verify(stage_dir, manifest):
                    T.require(all(T.read(p, 1_000_000) == v for p, v in captured.items()),
                              "recipe source changed during held transaction")
                    reopen(env, stage_dir, manifest)
                data, _ = Store019(args.store, create=True).build(
                    ways, inputs, ["factory"], verify=verify, reserve=args.reserve_bytes)
        elif args.task == "verify":
            with Store019(args.store).view(args.generation) as (key, root, record):
                data = {"generation": key, "result": reopen(env, root / "stages", record)}
        elif args.task == "compare":
            data = compare(env, Store019(args.store), Store019(args.other),
                           args.generation, args.other_generation, args.strict_twins)
        elif args.task == "recover":
            data = Store019(args.store).recover_staging(apply=args.apply)
        elif args.task == "prune":
            data = Store019(args.store).prune(args.generation, apply=args.apply)
        else:
            data = {"version": VERSION, "status": T.SCOPE, "runtime_blockers": T.FRONTIER,
                    "new_native_gates": [], "installable_media_permitted": False}
        sys.stdout.buffer.write(T.encode(data))
        return 3 if args.task == "release-guard" else 0
    except (OSError, ValueError, TypeError, KeyError, IndexError, ImportError, AttributeError,
            struct.error, zlib.error, subprocess.SubprocessError) as exc:
        print("refused: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(cli())
