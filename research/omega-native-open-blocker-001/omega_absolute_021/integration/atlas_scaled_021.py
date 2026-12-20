"""Bounded FEA/diagnostic renderer for scale fixtures, using frozen wire codecs.

Only a grid origin from four independently testable phases may change. No
road coordinate is moved to add a label, and no OEM Atlas frame is claimed.
"""

PHASES = ((0,0),(0,1),(1,0),(1,1))
KEY = "scaled_lab_grid_021"

def render(base16, road, names_pack, graphics):
    import atlas_scene_017 as old
    from atlas_grid_020 import clip_plan, PITCH
    from lab_build_018 import encode
    from source_domains_018 import graphic_policy
    policy = graphic_policy(graphics)
    tiles, writer = old.utilities(base16)
    names = names_pack["street_names"]
    counts = []
    for phase in PHASES:
        candidate = clip_plan(road,names_pack,tiles,phase)
        counts.append(list(candidate[3]))
        if not candidate[3]:
            break
    else:
        raise ValueError("no exact owner cell anchor for every unchanged typed S7 street")
    grid, atoms, choices, _, ids, points, collapsed = candidate
    for rd, options in sorted(choices.items()):
        _, edge, _, cell, a, b, street, keys = min(options)
        atoms[3,cell].append(old.Atom(edge,None,3,cell,a,b,old.display_name(names,rd,policy),
                                    rd,street,keys))
    provenance = []
    for lc in sorted(atoms):
        atoms[lc].sort(key=lambda a:(bool(a.label),a.edge,a.number or 0,a.rd))
        provenance.extend(a.provenance(i) for i,a in enumerate(atoms[lc]))
    fea = old.serialize(grid,atoms,writer)
    rows, g = old.read_fea(fea)
    old.require(g == [grid.x,grid.y,PITCH,PITCH,grid.nx,grid.ny], "FEA phase changed in wire")
    n,t = old.verify_lineage(rows,provenance,road["owners"],names,policy)
    old.require(t == len(names), "label anchor coverage changed")
    bindings = dict(**ids,label_policy=policy,grid=g,features=provenance,fea_sha256=old.sha(fea))
    files = {old.FEA_NAME:fea,old.LINEAGE_NAME:encode(bindings)}
    axes = tuple(zip(*points,strict=True))
    center = tuple((min(z)+max(z))//2 for z in axes)
    span = max(max(z)-min(z) for z in axes)
    cameras = [
        ("SCENE-50000-T0",50000,0,center,max(PITCH,span*3)),
        ("SCENE-100000-T0",100000,0,center,max(PITCH,span*3)),
        ("SCENE-200000-T0",200000,0,center,max(PITCH,span*3)),
        ("SCENE-200000-T1",200000,1,(center[0]+span//32,center[1]-span//48),max(PITCH,span*3)),
        ("SCENE-200000-T2",200000,2,center,max(PITCH,span*3)),
        ("SCENE-500000-T0",500000,0,center,max(PITCH,span*3)),
        ("SCENE-200000-ORIGIN",200000,0,(min(axes[0])+240,30),1024)]
    frames = []
    for tag,scale,turn,point,extent in cameras:
        raw, proof = old.compose(rows,scale=scale,turn=turn,center=point,extent=extent)
        old.require((proof["road_pixels"]>0) == (scale != 500000) and
                    (proof["text_pixels"]>0) == (scale == 200000),"diagnostic scale policy")
        fn = tag + ".NON_DRIVABLE.png"
        files[fn] = raw
        frames.append({"file":fn,**proof})
    old.require(len({f["sha256"] for f in frames if f["scale"]==200000}) == 4,
                "distinct panning/rotation/local cameras collapsed")
    title = next(f for f in frames if f["scale"]==200000)
    summary = dict(schema="omega017-held-fea-v1",release=old.NO_GO,**ids,
                   installable=False,live_atlas=False,physical_frame=False,gates_promoted=[],
                   native_font_selection=False,native_rendered_pixels=0,
                   display_scope="independent host only",files={k:old.record(v) for k,v in sorted(files.items())},
                   grid=g,label_policy=policy,type190_fragments=sum(r.kind==190 for r in rows),type195_titles=t,
                   title_keys_at_200000=[q["text"] for q in title["labels"]],
                   source_s5_occurrences=len(road["owners"]),source_logical_edges=n//3,
                   reciprocal_copy_collapse=len(road["owners"])-n//3,rounded_point_only_fragments=collapsed,
                   wire_roundtrip_exact=True,frame_proofs=frames,font={"mode":"author diagnostic 3x5 only"})
    summary[KEY] = dict(schema="omega021-scaled-authored-fea-grid-v1",
                        candidate_missing_rd=counts,chosen_phase_xy=list(phase),pitch=PITCH,
                        all_exact_S7_names_present=True,coordinates_shifted=False)
    return {**files,old.PROOF_NAME:encode(summary)}

def verify(base16, road, names_pack, graphics, files):
    """Independent wire/anchors then regenerate and check actual camera bytes."""
    from atlas_stages_018 import verify as decode
    summary, provenance = decode(road,names_pack,files)
    if files != render(base16,road,names_pack,graphics):
        raise ValueError("scaled FEA camera or phase bytes differ on readback")
    return summary,provenance
