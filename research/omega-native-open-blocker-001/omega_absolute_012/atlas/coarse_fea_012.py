"""Graph-bound H26 200000-only FEA experiment; no provider, route or release.

No original record or graph byte is authored anew. The sole extension is an
explicit visual policy on the exact H26 atoms, using an independently verified
slot-visibility bit. Preserve all old bytes at the row level. No OEM policy
inference, no magic/signature/edition field, no live renderer or media.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import importlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import zlib

BASE = "f3811485a3f76977114d70ed045037f89980812b"
TREE = "research/omega-native-open-blocker-001"
STATUS = "BLOCKER 001 / NO_GO"
GRAPH_NAME = "GEO-BASIS.NON_DRIVABLE.mp0lab"
OLD_FEA_NAME = "GRAPH-DISPLAY.NON_DRIVABLE.fealab"
OLD_PROOF_NAME = "GRAPH-DISPLAY-RECEIPT.json"
FEA_NAME = "GRAPH-DISPLAY-200K.NON_DRIVABLE.fealab"
PROOF_NAME = "H26-COARSE-FEA-012.json"
EXPECTED = {
    GRAPH_NAME: (1_577_462, "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"),
    OLD_FEA_NAME: (221_668, "26f07286a00963867ea1ed057cc3c73ca1532f47c7c5ea0a9b22136ed78b8119"),
    OLD_PROOF_NAME: (7300, "7ba008dec810349ab1a9155248c4692b4cb746f2a608a087db309f26d810c292"),
}
ORIG_FEA_SHA = "dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b"
HEADER = 404
L3 = 100 + 76*3
HEAD_MAX = 1_000_000
TILE = struct.Struct(">IIH")
LINE = struct.Struct(">BBHiiiB")
MASK = 4
SUBTYPE = 1025
SLOT = 11
CLASSES = frozenset(("motorway", "trunk", "primary"))
MAX_EDGES = 24
DEPS = (
    "omega_absolute_007/graph-atlas/graph_lod_mf7.py",
    "omega_absolute_007/graph-atlas/graph_lod_verify_mf7.py",
    "omega_absolute_006/FEA-CELL-CORPUS.json",
    "omega_absolute_011/atlas/optical_media_011.py",
    "omega_absolute_011/atlas/optical_atlas_011.py",
)


def need(ok, why):
    if not ok:
        raise ValueError(why)


def hx(b):
    return sha256(b).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def pretty(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def record(b):
    return {"bytes": len(b), "sha256": hx(b)}


def exact_repo(repo):
    repo = repo.resolve(strict=True)
    need(repo.is_dir(), "missing frozen 011 checkout")
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args])
    need(git("rev-parse", "HEAD").strip().decode() == BASE, "wrong exact OMEGA 011 base")
    stage = repo / TREE
    def frozen(rel):
        path = stage / rel
        need(path.is_file() and not path.is_symlink() and
             path.read_bytes() == git("show", f"{BASE}:{TREE}/{rel}"), "frozen dependency changed: "+rel)
    for rel in DEPS:
        frozen(rel)
    sys.path[:0] = [str(stage/n) for n in (
        "omega_absolute_011/atlas", "omega_absolute_010/atlas-storage",
        "omega_absolute_007/graph-atlas", "omega_absolute_008/system-storage",
        "omega_absolute_007/emulation", "omega_absolute_006",
        "h14b_factory", "h13_factory", "h6_factory",
    )]
    optics = importlib.import_module("optical_media_011")
    for rel in optics.HELPERS:
        frozen(rel)
    lod = importlib.import_module("graph_lod_mf7")
    reader = lod.frozen_module(repo,"omega_absolute_006/fea_verify_mf6.py")
    tiles = lod.frozen_module(repo,"omega_absolute_006/fea_tiles_mf6.py")
    road = lod.frozen_module(repo,"omega_absolute_005/mp0_full_readback.py")
    rect = importlib.import_module("graph_lod_verify_mf7")
    atlas = importlib.import_module("optical_atlas_011")
    return repo, stage, lod, reader, tiles, road, rect, atlas


def plain_read(path, expected_bytes=None):
    need(not path.is_symlink() and path.is_file(), "private artifact must be an ordinary file")
    st = path.stat()
    need(st.st_nlink == 1 and 0 < st.st_size <= 8_000_000 and
         (expected_bytes is None or st.st_size == expected_bytes), "private artifact extent/alias")
    with path.open("rb") as f:
        raw = f.read(8_000_001)
    need(len(raw)==st.st_size, "private artifact changed while reading")
    return raw


def load_held(held):
    need(not held.is_symlink() and held.is_dir() and held.name.endswith(".NON_DRIVABLE")
         and {p.name for p in held.iterdir()} == set(EXPECTED), "require an exact held H26 directory")
    got = {}
    for name,(nb,fp) in EXPECTED.items():
        b = plain_read(held/name,nb)
        need(hx(b)==fp,"held H26 pairing pin mismatch: "+name)
        got[name] = b
    need(got[OLD_FEA_NAME][:88] == bytes(88) and not any(got[GRAPH_NAME][48:64]),
         "enabled author resource not permitted")
    return got


def group(edges, degree, protected):
    """Contiguous typed occurrences only; coordinates alone can never join."""
    out = []
    chain = []
    def finish():
        if chain:
            out.append(tuple(chain))
            chain.clear()
    for k,row in sorted(edges.items()):
        if row[4] not in CLASSES:
            finish()
            continue
        if chain:
            prior = chain[-1]
            e = edges[prior]
            if not (prior[:2]==k[:2] and prior[2]+1==k[2] and e[1]==row[0] and e[3]==row[2]
                    and e[4:]==row[4:] and degree[e[1]]==2 and e[1] not in protected
                    and len(chain)<MAX_EDGES):
                finish()
        chain.append(k)
    finish()
    return tuple(out)


def source_paths(rect, g, groups, edges, degree, protected):
    """Reconstitute and independently clip the typed source occurrence list."""
    required={k for k,r in edges.items() if r[4] in CLASSES}
    seen=set()
    expected=Counter()
    paths=[]
    clips=Counter()
    for keys in groups:
        need(1<=len(keys)<=MAX_EDGES and set(keys)<=required-seen and len(set(keys))==len(keys),
             "coarse source lineage missing, foreign or duplicated")
        seen.update(keys)
        src=[edges[k] for k in keys]
        for i,(a,b) in enumerate(zip(src,src[1:])):
            node=a[1]
            u,v=keys[i],keys[i+1]
            need((u[0],u[1],u[2]+1)==v and node==b[0] and a[3]==b[2] and
                 a[4:]==b[4:] and degree[node]==2 and node not in protected,
                 "coarse source path crosses a typed junction, way or RD boundary")
        orig=(src[0][2], *(v[3] for v in src))
        pieces,dropped,aligned=rect.rectangle_strokes(g,orig)
        clips.update(rounded_point_only=dropped,seam_aligned_intervals=aligned,
                     chains=len([keys]),source_atoms=len(keys),fragments=len(pieces))
        for owner, path in pieces:
            expected[(owner,path)]+=1
        paths.append((keys,orig))
    need(seen==required and seen and expected, "coarse source occurrence coverage incomplete")
    return paths,expected,dict(clips),Counter(edges[k][4] for k in seen)


def tile_rows(b):
    """Parse only the final physical catalogue, including the full terminal row."""
    need(len(b)>=HEADER and b[:88]==bytes(88) and b[88:92]==b"\x00\x00\x00\x04",
         "not an explicit disabled four-level resource")
    x,y,X,Y,dx,dy,nx,ny,kind,num=struct.unpack_from(">10i",b,L3)
    need(kind==190 and num==4 and x<X and y<Y and min(dx,dy)>=2 and min(nx,ny)>=1 and
         nx*ny<=500_000 and X==x+dx*nx-1 and Y==y+dy*ny-1, "unexpected final-level grid")
    need(struct.unpack_from(">4I",b,L3+40)==(50000,100000,200000,500000),
         "unexpected exact coarse scale key order")
    at,=struct.unpack_from(">I",b,L3+72)
    headend=at+(nx*ny+1)*TILE.size
    need(HEADER<=at<headend<=len(b),"coarse directory outside artifact")
    rows=list(TILE.iter_unpack(b[at:headend]))
    need(rows[0][0]==headend and rows[-1]==(len(b),0,0),"coarse directory head/terminal")
    out=[]
    for ((a,n,c),(z,_,_)) in zip(rows,rows[1:]):
        need(headend<=a<=z<=len(b) and
             ((a==z and n==c==0) or (0<z-a<=n<=HEAD_MAX and c>0)),
             "coarse record interval")
        out.append((a,z,n,c))
    return (x,y,dx,dy,nx,ny),at,out


def write_extension(old, addition, reader, writer):
    """Repack only the final directory and cells. Earlier scopes stay exact."""
    grid,at,rows=tile_rows(old)
    need(set(addition)<=set(range(len(rows))) and all(addition.values()),"invalid extension cells")
    cells=[]
    for i,(a,z,n,c) in enumerate(rows):
        raw=(reader._payload(old[a:z],n) if c else b"")+b"".join(addition.get(i,()))
        count=c+len(addition.get(i,()))
        need(len(raw)<=HEAD_MAX and count<=65535,"coarse author exercise extent")
        cells.append(writer.Cell(raw,count))
    directory,payload=writer.emit_cells(cells,at+(len(cells)+1)*TILE.size)
    current=bytearray(old[:at]+directory+bytes(6)+payload)
    _,_,final=tile_rows(current)
    old_raw,old_stored=struct.unpack_from(">2I",old,92)
    maxima=(max(old_raw,max(c[2] for c in final)),max(old_stored,max(c[1]-c[0] for c in final)))
    struct.pack_into(">2I",current,92,*maxima)
    return bytes(current)


def extension_rows(body, count, cell, rect, grid):
    """Separate readback of strictly one-stroke, authored type190 records."""
    x,y,dx,dy,nx,ny=grid
    gx,gy=x+(cell%nx)*dx,y+(cell//nx)*dy
    X=min(gx+dx,x+dx*nx-1)
    Y=min(gy+dy,y+dy*ny-1)
    offset=0
    for i in range(count):
        need(offset+26<=len(body),"short coarse vector record")
        kind,flags,sub,n,ax,ay,mask=LINE.unpack_from(body,offset)
        need(kind==190 and flags==2 and sub==SUBTYPE and mask==MASK and
             2<=n<=96 and body[offset+17]==0, "not the bounded scale-200000 record policy")
        end=offset+22+4*n
        need(end<=len(body),"coarse vector extent")
        pt=struct.unpack_from(">2i",body,offset+18)
        need((ax,ay)==pt,"coarse record anchor differs from first vertex")
        shape=[pt]
        for ddx,ddy in struct.iter_unpack(">2h", body[offset+26:end]):
            need(ddx or ddy,"coarse builder may not hide an inter-stroke bridge")
            u,v=shape[-1]
            shape.append((u+ddx,v+ddy))
        need(all(gx<=u<=X and gy<=v<=Y for u,v in shape),"coarse shape outside owner")
        yield rect.canonical_stroke(shape), body[offset:end]
        offset=end
    need(offset==len(body),"coarse payload contains trailing record bytes")


def independent(old,new,old_read,reader,rect,expected):
    old_grid,old_start,old_rows=tile_rows(old)
    grid,start,rows=tile_rows(new)
    need(grid==old_grid and start==old_start and old[:92]==new[:92]
         and old[100:start]==new[100:start],"old header scale descriptors or earlier bytes changed")
    old_decoded,old_spans,summary=old_read
    # Existing per-level maxima come from the independent earlier parser.
    earlier=[s for s in old_spans if s[0]!=3]
    pmax=max([s[3]-s[2] for s in earlier]+[r[1]-r[0] for r in rows])
    lmax=max([s[4] for s in earlier]+[r[2] for r in rows])
    need(struct.unpack_from(">2I",new,92)==(lmax,pmax),"coarse maxima do not match independent input lengths")
    got=Counter()
    raw_extension={}
    old_rows_preserved=0
    cell_counts={}
    for i,((a,b,n,c),(u,v,m,k)) in enumerate(zip(old_rows,rows,strict=True)):
        need(k>=c,"missing original held coarse row")
        prev=reader._payload(old[a:b],n) if c else b""
        body=reader._payload(new[u:v],m) if k else b""
        need(body.startswith(prev),"an original L3 wire record changed")
        old_rows_preserved+=c
        for shape,wire in extension_rows(body[len(prev):],k-c,i,rect,grid):
            got[(i,shape)]+=1
            raw_extension.setdefault(i,[]).append(wire)
        if k-c:
            cell_counts[str(i)]=k-c
    need(got==expected,"coarse source/geometry multiset mismatch")
    return dict(old_all_level_rows=len(old_decoded),old_l3_wire_rows_preserved=old_rows_preserved,
                old_l0_l2_bytes_exact=True,old_l3_record_prefixes_exact=True,
                l3_descriptors_and_nominal_keys_exact=True,new_records=sum(got.values()),
                new_material_strokes=sum(got.values()),new_source_rectangles_exact=True,
                full_physical_level_end_verified=True,maximum_lengths=[lmax,pmax],
                changed_cells=cell_counts, independent_wire_reader=True,
                normalized_author_payload_sha256=hx(canonical(sorted(got.items())))), raw_extension


def original_coverage(repo,stage,source,env,atlas):
    from taxonomy import as_reader,cells,fea,from_iso,raw_records
    b=from_iso("7184",source)
    need(hx(b)==ORIG_FEA_SHA,"unexpected original FEA identity")
    desc=fea(as_reader(b),len(b))["levels"][3]
    picks=env["choose"](b[:HEADER])
    counts=Counter()
    bykind=Counter()
    candidates={}
    for i,_,_,chunk,n in cells(b,desc):
        for kind,flags,sub,npts,ax,ay,mask,start,_,end in raw_records(chunk,n):
            counts[(kind,mask)]+=1
            if mask&MASK:
                bykind[kind]+=1
            if (kind==190 and not mask&MASK) or (kind==125 and mask&MASK):
                candidates.setdefault(kind,(i,chunk[start:end]))
    need(set(candidates)=={125,190} and bykind[190]==bykind[195]==0
         and sum(bykind.values())==2205,"unexpected exact original coarse road/label coverage")
    controls=[]
    for kind,(i,raw) in sorted(candidates.items()):
        outcome=env["m3"].mask_slots(env["vm"],raw,env["textsec"])
        need(outcome["slot_bits"][SLOT]==MASK and
             outcome["tested_all_profile_slots"][SLOT] is (kind==125),"genuine stock mask contrast differs")
        controls.append(dict(kind=kind,mask=raw[16],cell=i,row_sha256=hx(raw),slot_11_visible=kind==125,
                             native_instruction_mask_contrast=True))
    archived=json.loads((stage/"omega_absolute_006/FEA-CELL-CORPUS.json").read_bytes())
    prior={name:{m:int(n) for m,n in item["levels"][3]["subtype_mask_counts"].items()}
           for name,item in sorted(archived["by_edition"].items())}
    need(len(prior)==8 and all(m and not any(int(k.split("/")[1])&MASK for k in m) for m in prior.values()),
         "historical type190 overview census must not be overclaimed")
    need(all(p["descriptor_by_slot"][SLOT]==3 for p in picks["profiles"]),"wrong stock original 1:200000 selector")
    return dict(original_fea_sha256=hx(b),original_disc_sha256=atlas.BNL,scope="exact host ISO read, no CDFS",
                actual_mapping_count=picks["mapping_count"],actual_local_controls=controls,
                all_l3_rows=sum(counts.values()),  visible_200000_records=sum(bykind.values()),
                visible_200000_counts_by_kind=dict(sorted(bykind.items())),
                type190_l3_masks_same_edition={str(k[1]):n for k,n in sorted(counts.items()) if k[0]==190},
                type195_l3_masks_same_edition={str(k[1]):n for k,n in sorted(counts.items()) if k[0]==195},
                archived_eight_type190_l3_active_200000_rows={k:0 for k in prior},
                original_type190_at_200000=False,original_type195_at_200000=False,
                not_oem_policy_equivalence=True)


def native(env, atlas, old, new, native_rows):
    shared=env["shared"]
    def open_blob(blob):
        def interval(x,n,label):
            need(0<=x<=len(blob)-n and n>0,"coarse component read extent")
            raw=blob[x:x+n]
            return raw,dict(bytes=n,offset=x,sha256=hx(raw),explicit_host_read=True)
        return atlas.CellReader(blob[:HEADER],len(blob),interval,env["directory"],None,env["raw_cell"])
    old_reader,new_reader=open_blob(old),open_blob(new)
    old_pick,new_pick=env["choose"](old[:HEADER]),env["choose"](new[:HEADER])
    gate=env["m3"].header_gate(env["vm"],new[:92])
    need(gate["decision"]=="MAGIC_MISMATCH" and old_pick==new_pick,
         "author resource was enabled or pre-existing selector altered")
    # Both anchors are exact immutable OMEGA 011 control probes.
    places=(
        ("kharkiv",(3623000,4999000),1280),
        ("pisochyn",(3610000,4996000),1600),
    )
    reports=[]
    for city,xy,extent in places:
        for slot in (10,11,12):
            view=atlas.View(city+"-"+str(slot),slot,xy,640 if city=="kharkiv" and slot==10 else extent,
                            1 if city=="pisochyn" and slot==10 else 0)
            l=new_pick["profiles"][0]["descriptor_by_slot"][slot]
            before,old_pixels=atlas.render_scene(env,old_reader,view,l)
            after,new_pixels=atlas.render_scene(env,new_reader,view,l)
            delta=env["base"].count_changes(old_pixels,new_pixels)
            if slot==SLOT:
                need(before["selected_geometry_rows"]==before["lab_plane_changed_pixels"]==0 and
                     after["lab_plane_changed_pixels"]>0 and after["selected_geometry_rows"]>0 and delta>0,
                     "coarse author layer did not create actual stock numerical pixels")
            else:
                need(delta==0 and before["plane_sha256"]==after["plane_sha256"],
                     "new 200000 layer changed old numeric viewport")
            reports.append(dict(camera=city,nominal_scale=after["nominal_scale_key"],
                                numeric_extent=view.extent,
                                level=l,actual_slot_byte=view.bit,
                                earlier_pixel_count=before["lab_plane_changed_pixels"],
                                new_pixel_count=after["lab_plane_changed_pixels"],
                                different_pixels=delta,earlier_plane_sha256=before["plane_sha256"],
                                new_plane_sha256=after["plane_sha256"],
                                new_geometry_rows=after["selected_geometry_rows"],
                                existing_geometry_rows=before["selected_geometry_rows"],
                                native_stores=sum(after["stock_stores_by_cell"].values()),
                                stock_row_xy_hashes_scope_sha256=hx(canonical(after["rows"]))))
    raw=native_rows[min(native_rows)][0]
    mask=env["m3"].mask_slots(env["vm"],raw,env["textsec"])
    need(mask["slot_bits"][10:13]==[2,4,8] and mask["tested_all_profile_slots"][10:13]==[False,True,False],
         "actual unchanged coarse bit gate did not discriminate")
    return dict(stock_selector_mapping_count=new_pick["mapping_count"],old_and_new_route_profile_exact=True,
                carried_disabled_header_gate=gate,actual_local_positive_and_negative_mask=mask,
                lab_views=reports,stock_numeric_directory=True,stock_numerical_raster=True,
                host_decode_for_held_cells=True,live_surface=False,native_full_atlas_frame=False)


def refusal(run, want):
    try:
        run()
    except ValueError as exc:
        need(want in str(exc),"unexpected negative cause: "+str(exc))
    else:
        raise ValueError("negative accepted: "+want)
    return want


def run(args):
    repo,stage,lod,reader,tiles,mp,rect,atlas=exact_repo(args.repo)
    held=load_held(args.held)
    old=held[OLD_FEA_NAME]
    grid,start,old_spans=tile_rows(old)
    old_read=reader.verify(old)
    proof=json.loads(held[OLD_PROOF_NAME])
    absolute=held[GRAPH_NAME]
    original=Path(args.original)
    # Validate twice only to separate cheap clear error and actual exact span read.
    from optical_media_011 import check_media
    check_media(original)
    with TemporaryDirectory(prefix="omega012-coarse-input-",dir=args.output.parent) as scratch:
        index,ir=lod.source_ir(repo,args.h26_zip,mp,Path(scratch))
        edges,degree,protected,bind=lod.bind_graph(mp,absolute,args.mf002_zip,index)
        need(bind==proof["immutable_binding"] and ir["logical_sha256"]==proof["source_index_logical_sha256"]
             and bind["immutable_counts"]["physical_s5"]==116090,"new visual rows not tied to exact H26 identities")
        gids=group(edges,degree,protected)
        plan,expected,spans,classes=source_paths(rect,grid,gids,edges,degree,protected)
        lineage=dict(canonical_source_occurrences=spans["source_atoms"], source_class_counts=dict(sorted(classes.items())),
                     lines_before_tile_clipping=len(plan),independent_grid_fragment_count=spans["fragments"],
                     protected_or_junction_nodes_are_not_joined=True,
                     source_ir_sha256=ir["logical_sha256"],old_graph_typed_provenance_sha256=bind["typed_provenance_sha256"],
                     exact_selected_keys_and_source_shapes_sha256=rect.digest_rows(plan),
                     rounded_point_only_intervals=spans["rounded_point_only"],
                     aligned_interval_count=spans["seam_aligned_intervals"],
                     shape_canonicalization="only strictly forward collinear interior points",
                     old_graph_roles_not_touched=True,
                     old_road_names_rd_s7_unchanged=True, new_labels_emitted=0)
        # Writer uses independent old clipping/arithmetic over the same fully typed plan.
        vector,writer=tiles.public_tools(repo)
        added=defaultdict(list)
        g=tiles.Grid(*grid)
        for _,original_path in plan:
            path=tiles.exact_reduce(original_path)
            fragments,_=tiles.pieces(g,path)
            for cell,part in fragments:
                rows,breaks=tiles.line_rows(vector,SUBTYPE,MASK,[part])
                need(len(rows)==1 and breaks==0,"unexpected grouped coarse fragment")
                added[cell].append(rows[0])
        if args.verify:
            names={GRAPH_NAME,FEA_NAME,PROOF_NAME}
            need(not args.output.is_symlink() and args.output.is_dir() and
                 {x.name for x in args.output.iterdir()}==names,"unknown coarse verification envelope")
            need(plain_read(args.output/GRAPH_NAME)==absolute,"coarse graph changed after author build")
            new=plain_read(args.output/FEA_NAME)
        else:
            new=write_extension(old,added,reader,writer)
        obs,new_rows=independent(old,new,old_read,reader,rect,expected)
        i=min(added)
        cases={}
        original_row=added[i][0]
        negatives=(
            ("wrong_real_scale_bit",original_row[:16]+b"\x08"+original_row[17:],"not the bounded scale-200000"),
            ("altered_real_geometry",original_row[:-1]+bytes([original_row[-1]^1]),"coarse source/geometry"),
        )
        for key,mutated,want in negatives:
            # Reconciles offsets, compression and sizes. Neither structurally
            # credible negative is used as success data or published on disk.
            altered=dict(added)
            altered[i]=[mutated,*added[i][1:]]
            fake=write_extension(old,altered,reader,writer)
            cases[key]=dict(sha256=hx(fake),reason=refusal(
                lambda:independent(old,fake,old_read,reader,rect,expected),want),
                            fresh_physical_directory_and_compression=True)
        env=atlas.runtime(stage,repo,args.decoded,args.modules)
        census=original_coverage(repo,stage,source=original,env=env,atlas=atlas)
        lab=native(env,atlas,old,new,new_rows)
        receipt=dict(schema="omega012-h26-viewport-200000-coarse-author-lab-v1",base=BASE,status=STATUS,
                     installable=False,native_provider=False,physical_test=False,gates_promoted=[],
                     native_header_enabled=False,iso_created=False,
                     actual_policy=dict(kind=190,flags=2,subtype=SUBTYPE,mask=MASK,level=3,
                                        nominal_scale=200000,global_slot=SLOT,classes=sorted(CLASSES),
                                        same_way_chain_cap=MAX_EDGES,unknown_style_semantics_unchanged=True,
                                        author_display_policy_not_oem=True,
                                        not_a_route_or_road_permission=True),
                     exact_input_fingerprints={n:record(b) for n,b in sorted(held.items())},
                     artifacts={GRAPH_NAME:record(absolute),FEA_NAME:record(new)},
                     geometry_binding=lineage,original_slot_discriminator=census,
                     independent_readback=obs,native_numeric_component=lab,
                     negative_repacked_candidate_checks=cases)
    if args.verify:
        need(plain_read(args.output/PROOF_NAME)==pretty(receipt),"coarse proof differs from actual repeated readback")
    else:
        lod.atomic_output(repo,args.output,{GRAPH_NAME:absolute,FEA_NAME:new,PROOF_NAME:pretty(receipt)})
    return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("repo","held","h26-zip","mf002-zip","decoded","modules","original","output"):
        p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--verify",action="store_true",help="reopen exact private artifact and recompute its evidence")
    args=p.parse_args()
    try:
        need(args.output.name.endswith(".NON_DRIVABLE") and args.output.parent.is_dir() and
             not args.output.parent.is_symlink(),"require a private disabled output path")
        if not args.verify:
            need(not args.output.exists() and not args.output.is_symlink(),"refuse to replace any output")
        sys.stdout.buffer.write(pretty(run(args)))
    except (ValueError,OSError,RuntimeError,KeyError,ImportError,subprocess.CalledProcessError) as exc:
        p.exit(2,"OMEGA 012 coarse FEA blocked: "+str(exc)+"\n")


if __name__=="__main__":
    main()

