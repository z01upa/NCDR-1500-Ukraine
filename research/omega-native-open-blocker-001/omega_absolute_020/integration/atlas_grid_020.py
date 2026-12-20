"""Make the exact Switchback LAB label witnesses representable without moving roads."""

from collections import defaultdict

PITCH = 256
PHASES = ((0, 0), (0, 1))
SCHEMA = "omega020-switchback-anchor-grid-v1"
GRID_RECORD = "switchback_grid"


def clip_plan(road, names_pack, tiles, phase):
    from atlas_scene_017 import Atom, require, edge_refs, exact_name, revision_ids, xy

    identities = revision_ids(road, names_pack)
    edges = edge_refs(road["owners"])
    names, physical = names_pack["street_names"], names_pack["edges"]
    require(set(physical) == {key for _, keys in edges.values() for key in keys},
            "missing address/road physical ownership")
    points = [xy(t[:2]) for (ends, _, _), _ in edges.values() for t in ends]
    axes = tuple(zip(*points, strict=True))
    west, south = ((min(axis) - origin) // PITCH * PITCH + origin
                   for axis, origin in zip(axes, phase, strict=True))
    nx, ny = ((max(axis) - low) // PITCH + 1
              for axis, low in zip(axes, (west, south), strict=True))
    require(nx * ny <= 2048, "scene exceeds local bounds")
    grid = tiles.Grid(west, south, PITCH, PITCH, nx, ny)
    atoms, choices = defaultdict(list), defaultdict(list)
    collapsed = 0
    for edge, ((ends, rd, street), keys) in edges.items():
        exact_name(names, rd)
        require(all((physical[k]["edge"], physical[k]["rd"], physical[k]["street_id"])
                    == (edge, rd, street) for k in keys), "address pack refers to another named S5")
        ab = tuple(xy(t[:2]) for t in ends)
        pieces, count = tiles.pieces(grid, ab)
        collapsed += count
        for i, (cell, line) in enumerate(pieces):
            require(len(line) == 2, "straight S5 clips must stay single-stroke")
            a, b = line
            for level in (1, 2, 3):
                atoms[level, cell].append(Atom(edge, i, level, cell, a, b, b"", rd, street, keys))
            if grid.anchor_owner(b) == cell:
                length_sq = (b[0] - a[0]) ** 2 + (b[1] - a[1]) ** 2
                choices[rd].append((-length_sq, edge, i, cell, a, b, street, keys))
    missing = tuple(sorted(set(names) - set(choices)))
    return grid, atoms, choices, missing, identities, points, collapsed


def render(base16, road, names_pack, graphics, profile):
    import atlas_scene_017 as old
    from lab_build_018 import encode
    from source_domains_018 import graphic_policy

    policy = graphic_policy(graphics)
    tiles, writer = old.utilities(base16)
    names = names_pack["street_names"]
    baseline = clip_plan(road, names_pack, tiles, PHASES[0])
    baseline_missing = [old.exact_name(names, rd).decode("ascii") for rd in baseline[3]]
    # This is a lab renderer for the reviewed Switchback fixture, not a general
    # guess about which names may be omitted or which cells can own an anchor.
    old.require(baseline_missing in ([], ["LAB RETURN"]), "unreviewed Switchback missing label set")
    phase = PHASES[bool(baseline_missing)]
    plan = clip_plan(road, names_pack, tiles, phase) if baseline_missing else baseline
    grid, atoms, choices, missing, identities, points, collapses = plan
    old.require(not missing, "no reviewed stable label anchor per RD after valid grid shift")
    for rd, candidates in sorted(choices.items()):
        _, edge, _, cell, a, b, street, keys = min(candidates)
        atoms[3, cell].append(old.Atom(edge, None, 3, cell, a, b,
                            old.display_name(names, rd, policy), rd, street, keys))
    features = []
    for level_cell in sorted(atoms):
        atoms[level_cell].sort(key=lambda a: (bool(a.label), a.edge, a.number or 0, a.rd))
        features.extend(atom.provenance(i) for i, atom in enumerate(atoms[level_cell]))
    wire = old.serialize(grid, atoms, writer)
    rows, reconstructed_grid = old.read_fea(wire)
    old.require(reconstructed_grid == [grid.x, grid.y, PITCH, PITCH, grid.nx, grid.ny],
                "decoded Switchback grid changed")
    road_count, title_count = old.verify_lineage(rows, features, road["owners"], names, policy)
    lineage = {**identities, "label_policy": policy, "grid": reconstructed_grid,
               "features": features, "fea_sha256": old.sha(wire)}
    out = {old.FEA_NAME: wire, old.LINEAGE_NAME: encode(lineage)}
    ext = tuple(zip(*points, strict=True))
    center = tuple((min(x) + max(x)) // 2 for x in ext)
    span = max(max(x) - min(x) for x in ext)
    views = ((50000, 0, (0, 0)), (100000, 0, (0, 0)), (200000, 0, (0, 0)),
             (200000, 1, (span // 32, -span // 48)), (200000, 2, (0, 0)), (500000, 0, (0, 0)))
    frames = []
    for scale, turn, pan in views:
        pos = tuple(a + b for a, b in zip(center, pan, strict=True))
        png, proof = old.compose(rows, scale=scale, turn=turn, center=pos, extent=max(PITCH, span * 3))
        old.require((proof["text_pixels"] > 0) == (scale == 200000)
                    and (proof["road_pixels"] > 0) == (scale != 500000),
                    "incorrect visible scale or camera")
        filename = f"SCENE-{scale}-T{turn}.NON_DRIVABLE.png"
        frames.append({"file": filename, **proof})
        out[filename] = png
    old.require(len({p["sha256"] for p in frames if p["scale"] == 200000}) == 3,
                "pan/turn produced indistinguishable diagnostics")
    title_frame = next(p for p in frames if p["scale"] == 200000)
    nocc, nlogical = len(road["owners"]), road_count // 3
    report = {
        "schema": "omega017-held-fea-v1", "release": old.NO_GO, **identities,
        "installable": False, "live_atlas": False, "native_font_selection": False,
        "gates_promoted": [], "physical_frame": False, "native_rendered_pixels": 0,
        "display_scope": "independent host only",
        "files": {k: old.record(v) for k, v in sorted(out.items())}, "grid": reconstructed_grid,
        "label_policy": policy, "type190_fragments": sum(x.kind == 190 for x in rows),
        "type195_titles": title_count, "title_keys_at_200000": [x["text"] for x in title_frame["labels"]],
        "source_s5_occurrences": nocc, "source_logical_edges": nlogical,
        "reciprocal_copy_collapse": nocc - nlogical, "rounded_point_only_fragments": collapses,
        "wire_roundtrip_exact": True, "frame_proofs": frames, "font": {"mode": "author diagnostic 3x5 only"},
        GRID_RECORD: {"schema": SCHEMA, "profile": profile, "zero_phase_missing": baseline_missing,
                      "selected_phase_xy": list(phase), "pitch": PITCH, "omitted_RD_labels": []},
    }
    return {**out, old.PROOF_NAME: encode(report)}


def verify_grid(base16, road, names_pack, scene, profile):
    """Cross-check the stated cause and choice; the frozen reader checks geometry and titles."""
    import atlas_scene_017 as old
    from lab_build_018 import parse

    report = parse(scene[old.PROOF_NAME])
    old.require(GRID_RECORD in report, "missing Switchback grid decision")
    proof = report[GRID_RECORD]
    wire_rows, grid = old.read_fea(scene[old.FEA_NAME])
    tiles, _ = old.utilities(base16)
    initial = clip_plan(road, names_pack, tiles, PHASES[0])
    missing = [old.exact_name(names_pack["street_names"], rd).decode("ascii") for rd in initial[3]]
    old.require(missing in ([], ["LAB RETURN"]), "unreviewed Switchback missing label set")
    selected = PHASES[bool(missing)]
    expected = {"schema": SCHEMA, "profile": profile, "zero_phase_missing": missing,
                "selected_phase_xy": list(selected), "pitch": PITCH, "omitted_RD_labels": []}
    old.require(old.encoded(proof) == old.encoded(expected) and grid[2:4] == [PITCH, PITCH]
                and (grid[0] % PITCH, grid[1] % PITCH) == selected
                and sum(row.kind == 195 for row in wire_rows) == len(names_pack["street_names"]),
                "cross-check of Switchback grid decision failed")
    return proof
