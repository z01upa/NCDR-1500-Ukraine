"""Verified fictional route overlay on exact FEA: multiple diagnostic cameras.

This never claims a live Atlas frame. The base layer is the independently
verified FEA reader. No route pixels or endpoint markers for held/no-path/
coincident decisions. Public receipts contain only hashes and small metadata.
"""
from hashlib import sha256
import struct
import zlib

from route_validation_019 import FOUND, NO_GO, audit_route, need
from lab_build_018 import encode, parse

ROUTE_PLAN="ROUTE-DIFF-018.json"
OVERLAY="ROUTE-OVERLAY-019.json"
PNG_MAGIC=b"\x89PNG\r\n\x1a\n"
MARKER=((0,0),(-1,0),(1,0),(0,-1),(0,1))
SCHEMA="omega019-lab-route-camera-audit-v1"


def sha(raw):
    return sha256(raw).hexdigest()


def read_png(raw, w, h):
    """Read the small known opaque PNG envelope, not arbitrary input pictures."""
    need(type(raw) is bytes and raw.startswith(PNG_MAGIC) and len(raw)<500_000,
         "unavailable diagnostic PNG")
    p=8
    chunks=[]
    for kind in (b"IHDR",b"IDAT",b"IEND"):
        need(p+12<=len(raw),"truncated diagnostic image")
        n,label = struct.unpack_from(">I4s",raw,p)
        end=p+8+n
        need(end+4<=len(raw) and label==kind, "unrecognized diagnostic image envelope")
        data=raw[p+8:end]
        need(zlib.crc32(label+data)==struct.unpack_from(">I",raw,end)[0],
             "diagnostic image CRC differs")
        chunks.append(data)
        p=end+4
    need(p==len(raw) and chunks[0]==struct.pack(">IIBBBBB",w,h,8,2,0,0,0) and not chunks[2],
         "diagnostic image dimensions or format differ")
    stride=3*w+1
    end=zlib.decompressobj()
    plane=end.decompress(chunks[1],h*stride+1)
    need(end.eof and not end.unused_data and not end.unconsumed_tail and len(plane)==h*stride and
         not any(plane[0::stride]),"wrong opaque RGB row envelope")
    return b"".join(plane[i+1:i+stride] for i in range(0,len(plane),stride))


def manual_project(q, center, turn, span, w, h):
    x,y = (q[i]-center[i] for i in range(2))
    if turn%2:
        x,y = -y,x
    if turn>=2:
        x,y = -x,-y
    def truncate(n, d):
        return n//d if n>=0 else -((-n)//d)
    return w//2+truncate(x*w,span), h//2-truncate(y*w,span)


def rgb_probe(plane, x, y, width):
    p=3*(y*width+x)
    return tuple(plane[p:p+3])


def one_view(features,strokes,pose,glyphs=None):
    from compose_017 import W,H,ROUTE,END,compose,project,line,encode_png
    tag,scale,turn,center,span=pose
    args=dict(scale=scale,turn=turn,center=center,extent=span)
    if glyphs is not None:
        args["glyphs"]=glyphs
    base,p=compose(features,**args)
    old=read_png(base,W,H)
    image=bytearray(old)
    route=set()
    centers=[]
    marks=set()
    seen=[]
    for a,b in strokes:
        x,z=project(a,center,turn,span),project(b,center,turn,span)
        need((x,z)==(manual_project(a,center,turn,span,W,H),
                     manual_project(b,center,turn,span,W,H)), "view origin or turn projection differs")
        route.update(line(x,z))
    for q in (strokes[0][0],strokes[-1][1]):
        x,y=manual_project(q,center,turn,span,W,H)
        centers.append([x,y])
        seen.append(0<=x<W and 0<=y<H)
        marks.update((x+a,y+b) for a,b in MARKER if 0<=x+a<W and 0<=y+b<H)
    need(all(0<=x<W and 0<=y<H for x,y in route),"stroke escaped bounded clipping window")
    for group,color in ((route,ROUTE),(marks,END)):
        for x,y in group:
            i=3*(y*W+x)
            image[i:i+3]=bytes(color)
    png=encode_png(bytes(image))
    decoded=read_png(png,W,H)
    # Re-open actual encoded bytes and extract colors, not renderer counters.
    mask,pins=set(),set()
    changed=0
    for pos in range(W*H):
        i=3*pos
        old_pixel=old[i:i+3]
        new_pixel=decoded[i:i+3]
        if old_pixel==new_pixel:
            continue
        changed+=1
        q=(pos%W,pos//W)
        if tuple(new_pixel)==ROUTE:
            mask.add(q)
        elif tuple(new_pixel)==END:
            pins.add(q)
        else:
            raise ValueError("overlay changed non-route RGB")
    need(mask==route-marks and pins==marks and changed==len(route|marks) and
         all(not visible or rgb_probe(decoded,x,y,W)==END for (x,y),visible in zip(centers,seen)),
         "PNG readback is not exact typed route or endpoint pixels")
    return png,dict(view=tag,scale=scale,turn_degrees=turn*90,camera=list(center),extent=span,
                    base_image_sha256=sha(base),overlay_sha256=sha(png),
                    unchanged_source_road_pixels=p["road_pixels"],unchanged_source_label_pixels=p["text_pixels"],
                    route_pixels=len(route),visible_route_after_markers=len(mask),endpoint_marker_pixels=len(pins),
                    endpoint_centers=centers,endpoint_in_canvas=seen,changed_pixels=changed)


def viewpoints(scene):
    base=next(f for f in scene["frames"] if f["scale"]==200000 and f["turn_degrees"]==0)
    (x,y),n=base["camera"],base["preview_extent"]
    return (
        ("BASE",200000,0,(x,y),n),
        ("PAN90",200000,1,(x+n//10,y-n//16),n),
        ("NEAR",100000,0,(x,y),max(2,n//2)),
        ("WIDE270",500000,3,(x,y),min(1_000_000,n*2)),
        ("OFF",200000,0,(x+3*n,y+3*n),n),
    )


def _pick(paths,start,target):
    need((start is None)==(target is None),"provide both exact S8 claim ids or neither")
    if start is not None:
        need(type(start) is type(target) is str and (start,target) in paths,
             "requested endpoint is not exact S8")
        return start,target
    choices=sorted(k for k,v in paths.items() if v["status"]==FOUND)
    historical=("WEST_EVEN","THROUGH_EVEN")
    return historical if historical in choices else (choices[0] if choices else None)


def diagnostic_overlay(pairs,raw_route,*,start=None,target=None,glyphs=None):
    """Build and verify two equivalent held diagnostics from exact inputs.

    pairs: {'a': (MP0 readback, name readback, FEA members), 'b': ...}.
    An explicitly held/no-path/coincident selection produces no PNG.
    """
    from atlas_stages_018 import verify
    from scene_read_017 import read_fea,FEA_NAME
    audited=audit_route(pairs,parse(raw_route))
    chosen=_pick(audited["a"],start,target)
    pics, views = {},{}
    for layer,(road,names,fea,*_) in sorted(pairs.items()):
        check, lineage=verify(road,names,fea)
        if chosen is None:
            views[layer]={"status":"NO_POSITIVE_EXACT_PAIR"}
            continue
        v=audited[layer][chosen]
        row = v["witness"]
        if v["status"] != FOUND:
            views[layer]={"status":v["status"],"named_claims":list(chosen)}
            continue
        features,A = read_fea(fea[FEA_NAME])
        index={q["edge"]:set(q["physical_s5_keys"]) for q in lineage["features"] if q["wire"][3]==190}
        for piece in row["edge_pieces"]:
            keys={piece["physical_s5"]}
            if piece["reciprocal_physical_s5"] is not None:
                keys.add(piece["reciprocal_physical_s5"])
            need(keys<=index.get(piece["logical_edge"],set()),"validated route chain is missing exact FEA lineage")
        facts=[]
        for camera in viewpoints(check):
            png,proof=one_view(features,v["strokes"],camera,glyphs)
            if camera[0] == "BASE":
                need(proof["route_pixels"]>0 and proof["endpoint_marker_pixels"]>0,
                     "base camera failed to see exact route")
            if camera[0] == "OFF":
                need(not proof["route_pixels"] and not proof["endpoint_marker_pixels"] and
                     proof["base_image_sha256"]==proof["overlay_sha256"],"offscreen route painted false pixels")
            n=f"ROUTE-{layer.upper()}-{camera[0]}.NON_DRIVABLE.png"
            pics[n]=png
            facts.append({**proof,"image":n})
        by_claim={q["claim"]:q for q in road["addresses"]}
        ends=[by_claim[c] for c in chosen]
        views[layer]=dict(status=FOUND,named_claims=list(chosen),
                          physical_s5_sequence=[q["physical_s5"] for q in row["edge_pieces"]],
                          logical_path=[q["logical_edge"] for q in row["edge_pieces"]],
                          clipped_stored_metric_units=row["clipped_stored_metric_units"],
                          attested_approaches=[[q["s5_key"],q["side"],q["number"],q["xy"]] for q in ends],
                          strokes=v["strokes"],viewports=facts,
                          # Explicit compatibility fields refer only to the base camera.
                          pixels=facts[0]["route_pixels"],endpoint_marker_pixels=facts[0]["endpoint_marker_pixels"])
    if pics:
        for p in viewpoints(check):
            name=p[0]
            need(pics[f"ROUTE-A-{name}.NON_DRIVABLE.png"]==pics[f"ROUTE-B-{name}.NON_DRIVABLE.png"],
                 "physical permutation changed visible diagnostic frame")
    return {**pics,OVERLAY:encode(dict(schema=SCHEMA,diagnostic_only=True,live_atlas=False,native_route=False,
                                       release=NO_GO,gates_promoted=[],route_receipt_sha256=sha(raw_route),
                                       independent_checked_pairs={k:len(v) for k,v in audited.items()},
                                       requested_claims=[start,target],selected_claims=chosen,layouts=views))}


def read_overlay(pairs,raw_route,members,*,start=None,target=None,glyphs=None):
    """Recompute source-bound camera views, verify outputs, prove PDX endpoints separately."""
    regenerated=diagnostic_overlay(pairs,raw_route,start=start,target=target,glyphs=glyphs)
    need(members==regenerated,"overlay files/receipt do not match exact verified typed render")
    r=parse(members[OVERLAY])
    for variant,z in r["layouts"].items():
        if z["status"] != FOUND:
            continue
        decoded = pairs[variant][3] if len(pairs[variant])>3 else None
        if decoded is None:
            z["PDX_both_endpoint_witnesses"]=None
            continue
        rows=[x for cat in decoded["pdx"]["categories"].values() for deck in cat[4:] for _,items in deck for x in items]
        z["PDX_both_endpoint_witnesses"]=all(any(x[8]==key and x[2]==number and
                                                  list(x[6:8])==xy for x in rows)
                                              for key,_,number,xy in z["attested_approaches"])
    return r["layouts"]
