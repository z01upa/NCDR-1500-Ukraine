#!/usr/bin/env python3
"""Actual empty→insert guest FEA sectors to an existing scoped Siemens raster oracle."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

import guest_optical_013 as g

PREDECESSOR = "omega_absolute_010/atlas-storage/ATLAS-BENELUX-OPTICAL-010.json"


def run(args):
    repo, orig = args.repo.resolve(), args.original.resolve()
    g.media_pin(orig)
    stage = g.stage_pin(repo)
    # Fixed ordinary graphics paths are checked independently against the
    # requested base. No change to the existing optical CLI or its receipt.
    for name in (PREDECESSOR, "omega_absolute_010/atlas-storage/atlas_pipeline_010.py",
                 "omega_absolute_010/atlas-storage/native_polygon_010.py",
                 "omega_absolute_009/atlas/stock_shared_plane_mf9.py",
                 "omega_absolute_009/atlas/stock_offscreen_line_mf9.py"):
        g.need((stage/name).read_bytes() == subprocess.check_output(
            ["git", "-C", repo, "show", f"{g.BASE}:{g.TREE}/{name}"]), f"baseline file differs: {name}")
    sys.path[:0] = [str(stage/"omega_absolute_010/atlas-storage"),
                   str(stage/"omega_absolute_009/atlas"), str(stage/"genesis_001")]
    from optical_extent_010 import Extent, cdfs_read, inflate_with_native_provenance
    from physical_witness import StockISO
    from native_physical import vm_support
    import atlas_pipeline_010 as a
    import stock_shared_plane_mf9 as shared

    old = json.loads((stage/PREDECESSOR).read_bytes())
    receipt = json.loads((g.HERE/"OPTICAL-GUEST-013.json").read_bytes())
    qmp = runpy.run_path(str(stage/g.EMU_HELPER))["QMP"]
    with tempfile.TemporaryDirectory(prefix="o13-atlas-source-") as td, orig.open("rb") as f:
        oracle = StockISO(f)
        t, work = args.toolchain_root.resolve(), Path(td)
        flash, report, env = g.build(t, args.sh4cc_root.resolve(), work)
        sess = g.guest(t, flash, env, orig, False, qmp, work)
        actual = g.compare_host(oracle, sess)
        g.need(actual == receipt["guest_empty_then_insert"] and report == receipt["guest_build"],
               "actual cold guest source differs from frozen transport record")
        _, result, pool, actual_sectors = sess
        h, _, fs, _, _ = result
        lba, size = fs[3][:2]
        cdfs, make, unpack, _, out, stack = vm_support(stage, stage/"one_road", args.decoded)
        def from_actual_guest(lba, n, label):
            g.need((lba, n) == (h["raw_lba"], h["raw_blocks"]), "guest has no matching read")
            return actual_sectors
        stored, win = cdfs_read(cdfs, out, stack, from_actual_guest, oracle,
                                Extent("BNLZ.FEA", lba, size, False),
                                h["fea_at"], h["fea_stored"], "real cold read")
        native, inf = inflate_with_native_provenance(make, unpack, out, stack, stored, h["fea_logical"])
        r = receipt["stock_fea_handoff"]
        g.need(win == r["stock_window_and_copy"] and inf == r["native_inflate"] and
               stored == pool[4096:4096+h["fea_stored"]] and g.hx(native) == r["inflated_sha256"],
               "native FEA leaf receipt no longer matches")
    g.media_pin(orig)
    _, f8, f5, vm, helpers = shared.context(repo, args.modules)
    rows = helpers[3]
    picks, skip = [], Counter()
    for num, (kind, flags, subtype, count, _, _, mask, lo, _, hi) in enumerate(rows(native, h["fea_rows"])):
        if 2 <= count <= 96 and mask & 1 and (
           (kind in shared.PALETTE and flags == 3) or
           (kind == 190 and flags == 2 and subtype & 255 in (0, 1, 2))):
            picks.append((num, native[lo:hi], mask))
        else:
            skip[f"{kind}/{flags}"] += 1
    g.need(len(picks) + sum(skip.values()) == h["fea_rows"], "unaccounted FEA record")
    lines = shared.Lines(repo, args.decoded, args.modules)
    g.need(lines.r.original_rom["image_sha256"] == a.EXPECTED_ROM, "unexpected stock graphics ROM")
    geometry, rejected = a.features(f5, vm, picks)
    primary, _ = a.render(shared, f8, f5, vm, lines, geometry)
    alt, _ = a.render(shared, f8, f5, vm, lines, geometry, turn=1, zoom=2, pan=(5, -5))
    g.need(primary == old["plane"] and {k: v for k, v in alt.items() if k != "rows"} == old["alternate"]
           and len(geometry) == old["features_within_scope"] and rejected == old["features_excluded_in_native_run_parser"]
           and primary["incorrect_stroke_join_negative"]["different_pixels"] > 0
           and primary["plane_sha256"] != alt["plane_sha256"], "stock pixel/negative oracle changed")
    def summary(p):
        return {k: v for k, v in p.items() if k != "rows"} | {
            "row_replay_receipt_sha256": g.hx(json.dumps(p["rows"], sort_keys=True).encode())}
    return dict(schema="omega013-guest-cdfs-fea-ddi-component-v1", status="BLOCKER 001 / NO_GO",
                guest_transport_receipt_sha256=g.digest(g.HERE/"OPTICAL-GUEST-013.json"),
                old_scope_same_component_output=True, earlier_component_receipt_sha256=g.digest(stage/PREDECESSOR),
                real_guest_empty_then_insert=True, actual_raw_sector_sha256=g.hx(actual_sectors),
                actual_stock_cdfs_tag=win, stock_decoded_fea_sha256=g.hx(native),
                records_declared=h["fea_rows"], records_rendered=len(geometry),
                not_rendered_wire_kind_and_flags=dict(skip), native_raster_primary=summary(primary),
                native_raster_rotated=summary(alt), live_ce=False, live_atlas_frame=False,
                native_surface=False, stock_glyphs_rendered=0, new_acceptance_criteria=[])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "original", "toolchain-root", "sh4cc-root", "decoded", "modules"):
        p.add_argument("--"+name, type=Path, required=True)
    print(json.dumps(run(p.parse_args()), ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
