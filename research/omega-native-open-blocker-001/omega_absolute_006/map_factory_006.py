#!/usr/bin/env python3
"""One offline OMEGA 006 entry point. It cannot emit OEM metadata, ISO or GO."""
from __future__ import annotations

from argparse import ArgumentParser
import ctypes
import os
from pathlib import Path
from shutil import rmtree
from struct import pack_into, unpack_from
import sys
from tempfile import mkdtemp
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile

import registry_contract as c
import detached_receipts as extras

PDX_PRIMARY = "quarantine/PDX-PRIMARY.NON_DRIVABLE.bin"
PDX_ROWS = "quarantine/PDX-ROWS.NON_DRIVABLE.bin"
PDX_PROOF = "receipts/PDX-PRIMARY.json"
STRAIGHT_WITNESS = "private/OSM-STRAIGHT-READBACK.NON_DRIVABLE.json"
ZROOT = "H26-METRIC.NON_DRIVABLE/"
WITNESS = "receipts/OFFLINE-CHECKS.json"


def h26_source(h26_path):
    with c.safe_zip(c.ordinary(h26_path, 32*2**20, c.H26_ARCHIVE)) as z:
        osm = c.member(z, "DUAL-SOURCE.osm", 100*2**20, c.H26_OSM, 91_132_112)
        old_crosswalk = c.member(z, "FINAL-CROSSWALK.private.json", 16*2**20, c.H26_CROSSWALK, 11_000_729)
        source = c.osm_intake(osm, c.H26_OSM, source_ledger=c.strict(old_crosswalk)["records"])
    return source, old_crosswalk


def held_source(repo, mf002):
    baseline_manifest = c.ordinary(repo/c.ROOT/"omega_absolute_005/HELD-TRANSACTION.json", 16000, c.MF005_MF)
    frozen = c.strict(baseline_manifest)
    with c.safe_zip(c.ordinary(mf002, 20*2**20, c.MF002)) as z:
        native_frozen = c.strict(c.member(z, ZROOT+"H26-MAP-FACTORY-002-MANIFEST.json", 10000, c.MF002_MF))
        c.need(set(native_frozen["resources"]) == set(frozen["resources"]) == c.HELD
               and native_frozen["release"] == frozen["release"] == "NO_GO"
               and native_frozen["exact_source_sha256"] == c.H26_OSM
               and native_frozen["rebound_crosswalk_sha256"] == c.MF002_CROSSWALK
               and native_frozen["installable"] is frozen["installable"] is False,
               "wrong exact MF002 or MF005 family")
        source = {role: c.member(z, ZROOT + row["file"], 4*2**20, row["sha256"], row["bytes"])
                  for role, row in native_frozen["resources"].items()}
        latest_crosswalk = c.member(z, ZROOT+"private/FINAL-CROSSWALK.private.json", 16*2**20, c.MF002_CROSSWALK)
    return frozen, source, latest_crosswalk


def lift_fea(base):
    # Copy only the prior established non-security format fields and scale keys.
    # Not a claim about a region, vendor identity, resource opening, or rendering.
    c.need(c.digest(base) == "941b99c321d788caa78709790bb93cd1deef668b7cf322aec6d77648d072940d"
           and base[:88] == bytes(88) and unpack_from(">I", base, 88)[0] == 4,
           "wrong frozen FEA input")
    b = bytearray(base)
    b[:13] = b"(*$SIEMENS&^)"
    b[64:66] = b"08"
    offset_list = []
    for level, count in enumerate(c.FEA_COUNTS):
        p = 100 + 76 * level
        c.need(unpack_from(">I", base, p+36)[0] == count, "wrong scale arity")
        offset_list += [p+40+x*4 for x in range(count)]
    c.need(tuple(unpack_from(">I", base, p)[0] for p in offset_list) == tuple(range(1,14)),
           "unrecognized FEA predecessor")
    for offset, number in zip(offset_list, c.SCALES, strict=True):
        pack_into(">I", b, offset, number)
    out = bytes(b)
    c.need(c.digest(out) == c.CANDIDATE_FEA and out[404:] == base[404:], "not the pinned MF005 FEA")
    return out


def pinned_evidence(repo):
    for name, pin in c.EVIDENCE_PINS.items():
        doc = c.strict(c.ordinary(repo/c.ROOT/"omega_absolute_005"/name, 2*2**20, pin))
        c.need(doc.get("release", doc.get("author_release")) == "NO_GO", "upstream proof not an offline experiment")
    return dict(sorted(c.EVIDENCE_PINS.items()))


def import_held(repo, mf002, h26, pdx_plan, pdx_path):
    source, old_crosswalk = h26_source(h26)
    prior, old, crosswalk = held_source(repo, mf002)
    mp0, _ = c.get_helper(repo, "omega_absolute_005/mp0_full_candidate.py").build(repo)
    resources = dict(old, MP0=mp0, FEA=lift_fea(old["FEA"]))
    for role, body in resources.items():
        row = prior["resources"][role]
        c.need(row["sha256"] == c.digest(body) and row["bytes"] == len(body)
               and row["previous_sha256"] == c.digest(old[role])
               and row["bound_to_experimental_mp0_sha256"] == c.digest(mp0),
               "offline baseline drift: " + role)
    c.need(mp0[94:] == old["MP0"][94:] and mp0[48:64] == bytes(16), "unexpected graph or authored token")
    result = {c.filenames(k): v for k, v in resources.items()}
    if pdx_plan is not None:
        p = c.get_helper(repo, "omega_absolute_005/pdx_primary_mf5.py")
        raw = c.ordinary(pdx_path, 2*2**20, pdx_plan["reviewed_rows_sha256"])
        physical_cty = resources["CTY"]
        logical = p.inflate_author_cty(physical_cty)
        binding = p.Binding(c.digest(mp0), c.digest(physical_cty), c.digest(logical), c.digest(raw))
        idx, b, proof = p.compile_bound_primary(pdx_plan["mode"], mp0, physical_cty, logical, raw, binding)
        result.update({PDX_PRIMARY: idx, PDX_ROWS: b, PDX_PROOF: c.pretty(proof)})
    return resources, result, source, old, old_crosswalk, crosswalk


def compile_straight(repo, config, osm_path):
    raw = c.ordinary(osm_path, 16*2**20, config["source_sha256"])
    source = c.osm_intake(raw, config["source_sha256"])
    path = "map_factory_002/osm_metric_compile.py"
    c.check_straight_support(repo)
    compiler = c.get_helper(repo, path)
    mp0, witness = compiler.compile_osm(raw, c.decimal_bbox(config["bbox_e7"]), budget=config["parcel_budget"])
    c.need(not witness["addresses_encoded"] and not witness["h26_used"] and witness["release"] == "NO_GO",
           "unexpected scope of pinned straight compiler")
    return {"MP0":mp0}, {c.filenames("MP0"):mp0, STRAIGHT_WITNESS:c.pretty(witness)}, source, raw, witness


def shape_registry(config, resources, local_files, source, support):
    evidence = []
    if config["profile"] == c.H26:
        evidence = [{"kind": "upstream_offline_not_live", "basename": name, "sha256": pin}
                    for name, pin in sorted(c.EVIDENCE_PINS.items())]
    context = c.digest(c.canonical({"base": c.BASE, "config": config, "source": source,
                                  "mp0": c.digest(resources["MP0"])}))
    recorded = {}
    for role in c.ROLES:
        role_paths = (c.filenames(role),) if role in resources else ()
        status = "held_complete_binary_not_native" if role_paths else "absent_not_a_native_requirement_claim"
        reason = None
        if role == "PDX" and PDX_PRIMARY in local_files:
            status = "detached_primary_only_full_resource_absent"
            role_paths = (PDX_PRIMARY, PDX_ROWS, PDX_PROOF)
            reason = "caller-pinned wire rows; format replay is not address provenance or registration"
        if not role_paths:
            recorded[role] = dict(state=status, artifacts=[], observed_links={}, lab_id=None,
                                  blocker="no integrated binary in this build profile")
            continue
        selected = c.digest(resources[role]) if role in resources else c.digest(local_files[PDX_PROOF])
        dependencies = {d: {"kind": why, "lab_id": c.reference(d, c.digest(resources[d]), context),
                            "physical_sha256": c.digest(resources[d])}
                        for d, why in c.JOINS.get(role, {}).items() if d in resources}
        recorded[role] = dict(state=status, artifacts=[c.receipt_ref(path, local_files[path]) for path in role_paths],
                              lab_id=c.reference(role, selected, context), observed_links=dependencies, blocker=reason)
    return {
        "schema":c.MANIFEST_SCHEMA, "base":c.BASE, "flags":dict(c.FLAGS), "source":source,
        "build_context_sha256":context, "config":config, "resource_inventory":recorded,
        "held_binary_count":len(resources), "regional_identity_scope":"LAB_ONLY_NOT_OEM_TOKEN",
        "rom_and_native_gate_claims":[], "upstream_evidence":evidence, "source_chain":support,
        "artifact_inventory":{name:c.receipt_ref(name, data) for name, data in sorted(local_files.items())},
    }


def fsync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def publish_exclusive(source, destination):
    # Atomically publish only a new directory. On platforms without a verified
    # no-replace primitive, stop rather than replacing an existing product.
    if os.name == "nt":
        os.rename(source, destination)
        return
    libc = ctypes.CDLL(None, use_errno=True)
    a, b = os.fsencode(source), os.fsencode(destination)
    if sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        rename = libc.renameat2
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rename.restype = ctypes.c_int
        rc = rename(-100, a, -100, b, 1)
    elif sys.platform == "darwin" and hasattr(libc, "renamex_np"):
        rename = libc.renamex_np
        rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
        rename.restype = ctypes.c_int
        rc = rename(a, b, 4)
    else:
        raise OSError("no exclusive directory rename; nothing published")
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), destination.name)


def write(output, data):
    c.need(output.name.endswith(".NON_DRIVABLE") and output.parent.is_dir() and not output.parent.is_symlink(),
           "output must be a fresh .NON_DRIVABLE directory below an existing parent")
    c.need(not os.path.lexists(output), "refuse to replace existing output")
    stage = Path(mkdtemp(prefix=".omega006-lab-stage-", dir=output.parent))
    try:
        for rel, raw in sorted(data.items()):
            p = Path(rel)
            c.need(not p.is_absolute() and "\\" not in rel and p.as_posix() == rel
                   and all(x not in ("..", ".") for x in p.parts)
                   and not p.name.lower().endswith(".iso") and 1 <= len(raw) <= c.MAX_OUTPUT,
                   "unexpected staging entry or extent")
            target = stage/p
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with os.fdopen(os.open(target, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "wb") as f:
                c.need(f.write(raw) == len(raw), "short staging write")
                f.flush()
                os.fsync(f.fileno())
        c.need({p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()} == set(data),
               "unexpected staged artifact")
        for name, raw in data.items():
            c.need(c.ordinary(stage/name, c.MAX_OUTPUT, c.digest(raw)) == raw, "staged byte readback")
        for folder in sorted((p for p in stage.rglob("*") if p.is_dir()), reverse=True):
            fsync_directory(folder)
        fsync_directory(stage)
        publish_exclusive(stage, output)
        fsync_directory(output.parent)
    finally:
        if stage.exists():
            rmtree(stage)


def build(args):
    from registry_readback import inspect_held, inspect_straight, inspect_pdx

    cfg = c.load_config(args.config)
    if cfg["profile"] == c.H26:
        c.need(args.mf002_zip is not None and args.h26_zip is not None and args.osm is None
               and (cfg["pdx"] is None) == (args.pdx_rows is None), "wrong inputs for fixed H26 replay")
        pinned_evidence(args.repo)
        binaries, files, inventory, old, old_cross, crosswalk = import_held(
            args.repo, args.mf002_zip, args.h26_zip, cfg["pdx"], args.pdx_rows)
        facts, cty = inspect_held(args.repo, binaries, old, old_cross, crosswalk, inventory)
        if cfg["pdx"] is not None:
            facts["detached_pdx"] = inspect_pdx(cfg["pdx"], binaries["MP0"], binaries["CTY"], cty,
                                                c.ordinary(args.pdx_rows, 2*2**20, cfg["pdx"]["reviewed_rows_sha256"]),
                                                files[PDX_PRIMARY], files[PDX_ROWS], files[PDX_PROOF])
        support = dict(h26_archive_sha256=c.H26_ARCHIVE, h26_crosswalk_sha256=c.H26_CROSSWALK,
                       mf002_archive_sha256=c.MF002, mf002_crosswalk_sha256=c.MF002_CROSSWALK,
                       mf005_manifest_sha256=c.MF005_MF)
    else:
        c.need(args.osm is not None and all(p is None for p in (args.mf002_zip, args.h26_zip, args.pdx_rows)),
               "wrong inputs for detached straight OSM compile")
        binaries, files, inventory, raw, witness = compile_straight(args.repo, cfg, args.osm)
        facts = inspect_straight(args.repo, cfg, raw, binaries["MP0"], witness)
        support = dict(external_osm_sha256=cfg["source_sha256"],
                       straight_support_manifest_sha256=c.check_straight_support(args.repo))
    if args.evidence:
        files[extras.PATH] = c.pretty(extras.check(args.evidence, binaries, inventory))
    files[WITNESS] = c.pretty(facts)
    report = shape_registry(cfg, binaries, files, inventory, support)
    if args.output is not None:
        write(args.output, dict(files, **{c.MANIFEST:c.pretty(report)}))
    return report


def main():
    a = ArgumentParser(description=__doc__)
    for arg in ("repo","config","mf002-zip","h26-zip","osm","pdx-rows","output"):
        a.add_argument("--"+arg, type=Path, required=arg in ("repo","config"))
    a.add_argument("--evidence", action="append", default=[], metavar="TYPE=FILE",
                   help="optional exact reviewed receipt; adds evidence only, never a held binary")
    try:
        sys.stdout.buffer.write(c.pretty(build(a.parse_args())))
    except (ValueError, OSError, KeyError, TypeError, IndexError, BadZipFile, ParseError) as exc:
        a.exit(2, "BLOCKED (no release): " + str(exc) + "\n")


if __name__ == "__main__":
    main()
