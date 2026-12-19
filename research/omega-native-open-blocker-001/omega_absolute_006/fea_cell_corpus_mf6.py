"""Read-only type190 tiling census on eight pinned ISO editions; hashes only."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

IDS = ("7178","7182","7183","7184","7185","7186","7187","7188")
STAGE = "research/omega-native-open-blocker-001"


def one(repo, edition, iso):
    base = repo / STAGE
    sys.path[:0] = [str(base/k) for k in ("h14b_factory","h13_factory","h6_factory","omega_absolute_005")]
    from taxonomy import as_reader, cells, fea, from_iso, raw_records, ISOS
    from fea_vector_mf5 import decode_geometry, need, runs
    blob = from_iso(edition, iso)
    levels = []
    for li, desc in enumerate(fea(as_reader(blob), len(blob))["levels"]):
        origin_x, origin_y, declared_x, declared_y = desc["bounds"]
        dx, dy = desc["pitch"]
        nx, ny = desc["grid"]
        counts = Counter()
        profile_counts = Counter()
        ends = defaultdict(Counter)
        seam_edges = defaultdict(set)
        samples = {}
        for cell_i, _, _, block, n in cells(blob, desc):
            x = origin_x + (cell_i % nx) * dx
            y = origin_y + (cell_i // nx) * dy
            X, Y = x + dx, y + dy
            for kind, flags, subtype, nv, ax, ay, mask, start, geom, finish in raw_records(block, n):
                if kind != 190:
                    continue
                need(flags == 2 and nv >= 2 and li > 0, "unknown vector wire profile")
                whole = decode_geometry(block[geom:finish], nv)
                paths = runs(whole.display)
                def owner(p):
                    u, v = p
                    return x <= u <= X and y <= v <= Y
                counts["records"] += 1
                counts["absolute_vertices"] += nv
                counts["anchor_outside_closed"] += not owner((ax, ay))
                counts["absolute_outside_closed"] += sum(not owner(p) for p in whole.absolute)
                counts["displayed_outside_closed"] += sum(not owner(p) for path in paths for p in path)
                counts["records_outside_closed"] += any(not owner(p) for path in paths for p in path)
                counts["records_with_multiple_runs"] += len(paths) > 1
                counts["anchor_equals_first_wire_point"] += (ax, ay) == whole.absolute[0]
                counts["drawable_runs"] += len(paths)
                counts["visible_singletons"] += sum(len(p) == 1 for p in paths)
                profile_counts[(subtype,mask)] += 1
                closed_vs_half_open = any((u==X or v==Y) for path in paths for u,v in path)
                counts["records_with_east_or_north_boundary"] += closed_vs_half_open
                for path in paths:
                    if len(path) < 2:
                        continue
                    for j, p in enumerate(path):
                        u, v = p
                        if (u in (x,X) or v in (y,Y)) and owner(p):
                            at_end = j in (0, len(path)-1)
                            counts["boundary_vertices"] += 1
                            counts["boundary_endpoint_occurrences"] += at_end
                            if at_end:
                                ends[(p,subtype,mask)][cell_i] += 1
                    for a,b in zip(path,path[1:]):
                        if a == b:
                            counts["zero_drawable_segments"] += 1
                            continue
                        if (a[0]==b[0] and a[0] in (x,X)) or (a[1]==b[1] and a[1] in (y,Y)):
                            counts["seam_aligned_segment_occurrences"] += 1
                            seam_edges[(min(a,b),max(a,b),subtype,mask)].add(cell_i)
                # Circumstances only and record hashes, no coordinates or original record bytes.
                for accept, name in ((closed_vs_half_open,"closed_not_half_open"),
                    (not owner((ax,ay)), "anchor_outside_closed"),
                    (any(not owner(p) for p in whole.absolute), "absolute_outside_closed")):
                    if accept and name not in samples:
                        samples[name] = dict(cell=cell_i, cell_record_offset=start,
                            record_sha256=sha256(block[start:finish]).hexdigest())
        links = Counter()
        for (p,_,_), by_cell in ends.items():
            links[f"{len(by_cell)}_cells"] += 1
            if len(by_cell) == 1:
                external=(p[0] in (origin_x,origin_x+nx*dx) or p[1] in (origin_y,origin_y+ny*dy))
                links["single_cell_outer" if external else "single_cell_internal"] += 1
            else:
                rows=[c // nx for c in by_cell]
                cols=[c % nx for c in by_cell]
                links["adjacent_or_corner"] += max(rows)-min(rows)<=1 and max(cols)-min(cols)<=1
            links["multi_occurrence_in_one_cell"] += max(by_cell.values()) > 1
        seam = Counter(f"{len(owners)}_cells" for owners in seam_edges.values())
        levels.append(dict(level=li, grid=desc["grid"], pitch=desc["pitch"],
            declared_span_matches_nominal_grid=[declared_x-origin_x==nx*dx,declared_y-origin_y==ny*dy],
            vector=dict(counts), endpoints=dict(links), exact_seam_aligned_segment_keys=dict(seam),
            subtype_mask_counts={f"{k}/{m}":n for (k,m),n in sorted(profile_counts.items())},
            original_witnesses=samples))
    return edition, dict(iso_sha256=ISOS[edition], fea_sha256=sha256(blob).hexdigest(), levels=levels)


def run(repo, origin, jobs=3):
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        futures=[pool.submit(one,repo,edition,origin/f"CD_{edition}.iso") for edition in IDS]
        by_edition = dict(work.result() for work in futures)
    summary = Counter()
    endpoints = Counter()
    seams = Counter()
    for o in by_edition.values():
        for layer in o["levels"]:
            summary.update(layer["vector"])
            endpoints.update(layer["endpoints"])
            seams.update(layer["exact_seam_aligned_segment_keys"])
    return dict(schema="mf6-original-type190-tile-census-v1",
                scope="offline original geometry via 005-replayed vector codec; no rendering/LOD classification",
                by_edition=by_edition, total_drawables=dict(summary),
                distinct_boundary_endpoint_and_style_keys_by_edition=edges_sorted(endpoints),
                distinct_seam_segment_and_style_keys_by_edition=edges_sorted(seams),
                opaque_or_proprietary_bytes_emitted=False, release="BLOCKER 001 / NO_GO")


def edges_sorted(c):
    return {k:c[k] for k in sorted(c)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--isos", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3, choices=(1,2,3,4))
    a=p.parse_args()
    print(json.dumps(run(a.repo,a.isos,a.jobs), sort_keys=True))


if __name__ == "__main__":
    main()
