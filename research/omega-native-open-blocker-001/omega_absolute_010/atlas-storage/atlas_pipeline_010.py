"""Actual FEA buffers -> stock bulk projection/dispatch -> software DDI RGB565.

The outputs are bounded, caller-owned component planes, not native Atlas/CID.
Use untouched local inputs. No live allocator, surface, or service is replaced.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib
import json
from pathlib import Path
import struct
import subprocess
import sys

BASE = "8768613593da0e81b8aa71d5d656eb06712d28c3"
TREE = "research/omega-native-open-blocker-001"
EXPECTED_ROM = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
WINDOW_BOUNDS = 1_600_000
PEN_UP = (-18_000_000, -18_000_000)
SCREEN_BREAK = (-10_000, -10_000)
WORLD, FRAMED = 0x17150000, 0x17160000
GUARD = b"\x7f\x50\xa2\xdd\x14\xaf\x91\x50"
STATUS = "BLOCKER 001 / NO_GO"

def need(condition, message):
    if not condition:
        raise ValueError(message)

def hx(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()

def pinned_repo(repo):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args])
    need(git("rev-parse", "HEAD").decode().strip() == BASE, "wrong parent revision")
    stage = repo/TREE
    # Only fixed ordinary helpers from the requested immutable baseline.
    fixed = ("omega_absolute_009/atlas/stock_shared_plane_mf9.py",
             "omega_absolute_009/atlas/stock_offscreen_line_mf9.py",
             "omega_absolute_009/atlas/native_graphics_init_mf9.py",
             "omega_absolute_008/system-storage/qemu_atapi_matrix_008.py",
             "omega_absolute_007/emulation/r2d_optical_lifecycle_mf7.py",
             "omega_absolute_007/emulation/r2d_video_mf7.py",
             "genesis_001/native_physical.py", "genesis_001/physical_witness.py",
             "genesis_002/emulation.py", "h22_process/author_bitstream.py")
    for name in fixed:
        need((stage/name).read_bytes() == git("show", f"{BASE}:{TREE}/{name}"),
             f"changed baseline helper: {name}")
    return stage

def split_vertices(points, marker):
    """Independent range oracle: renderer consumes actual stock run arguments."""
    first = None
    result = []
    for i, point in enumerate((*points, marker)):
        if point == marker:
            if first is not None:
                result.append((first, tuple(points[first:i])))
                first = None
        elif first is None:
            first = i
    return tuple(result)

def i32xy(points):
    return b"".join(struct.pack("<2i", *p) for p in points)

def view_config(shared, f8, points, turn, zoom, pan):
    """Only explicit numeric optics. No HWND/DC, no OEM procedure return."""
    real = tuple(points)
    need(real and turn in (0,1,2,3) and zoom in (1,2,4), "numeric viewport")
    columns = tuple(zip(*real, strict=True))
    center = tuple((min(k)+max(k))//2+d for k,d in zip(columns,pan,strict=True))
    extent = max(16,2*max(max(k)-min(k) for k in columns)//zoom)
    need(extent < WINDOW_BOUNDS, "unreviewed viewport extent")
    W,H = shared.W,shared.H
    ox, oy = W//2,209-H//2
    cos, sin = ((32768,0),(0,32768),(-32768,0),(0,-32768))[turn]
    def set_args(vm):
        numeric = bytearray(64)
        struct.pack_into("<2I", numeric, 0x20, f8.WND, f8.D)
        struct.pack_into("<I", numeric, 0x3c, f8.ROT)
        vm.put(f8.V, numeric)
        vm.put(f8.D, struct.pack("<4i", extent, extent, *center))
        vm.put(f8.ROT, struct.pack("<6i", 0, 0, cos, sin, ox, oy))
        vm.put(f8.WND, struct.pack("<4i", oy, ox, H, W))
    def expected(point):
        if point == PEN_UP:
            return SCREEN_BREAK
        def div(n):
            return -(abs(n)//extent) if n < 0 else n//extent
        dx, dy = div((point[0]-center[0])*W),div((point[1]-center[1])*H)
        x, y = ((dx,dy),(-dy,dx),(-dx,-dy),(dy,-dx))[turn]
        return ox+x,209-oy-y
    return set_args, expected

def features(f5, vm, mat):
    compiled = []
    rejected = []
    for index, raw, mask in mat:
        hdr, offset, steps = f5.stop_before_allocation(vm,raw,mask&1)
        count, = struct.unpack_from("<I",hdr,4)
        need(2<=count<=96, "features outside scoped decoder")
        points, d = f5.stock_xy(vm,raw[offset:],count,hdr)
        chains = split_vertices(points,f5.PEN_UP)
        need(chains, "no real vertices after valid decoding")
        polygon = hdr[0] != 190
        if not all((3 if polygon else 2)<=len(seq)<=96 for _,seq in chains):
            rejected.append(dict(row=index, native_run_sizes=[len(seq) for _,seq in chains],
                                 reason="one or more runs outside verified software leaf extent"))
            continue
        compiled.append((index,raw,hdr,points,steps,d))
    return compiled,rejected

def dispatch(vm, f5, disp, framed, style, *, polygon):
    """Observe the stock wrapper ingress once per consumed run.

    A later scan is a detached call on the actual preceding scanner cursor
    and buffer. Never return from a graphics wrapper in the harness.
    """
    wrapper = 0x1078180 if polygon else 0x10780D0
    target_allowed = (0x104AE80,0x104B12E)
    truth = split_vertices(framed,f5.SCREEN_BREAK)
    screen = i32xy(framed)
    observed = []
    cursor = 0
    for num,(start,expect) in enumerate(truth):
        def setup(machine):
            machine.put(f5.DISP,disp)
            machine.put(FRAMED-len(GUARD),GUARD+screen+GUARD)
            machine.put(f5.HEADER,struct.pack("<4I",f5.DISP,*style,0))
        if num == 0:
            vm.run(b"", entry=0x104AE80, stop_at=wrapper, allowed=target_allowed,
                   abi=dict(r4=f5.DISP,r5=style[0],r6=style[1]),
                   setup=setup,budget=6000,output_size=0)
        else:
            vm.run(b"", entry=0x104AF0A, stop_at=wrapper, allowed=target_allowed,
                   abi=dict(r12=cursor,r14=f5.HEADER),
                   setup=setup,budget=6000,output_size=0)
        args = vm.regs()
        need(args["r4"] == FRAMED+8*start and args["r5"] == len(expect)
             and args["r12"] == start+len(expect),"wrong stock run ingress/cursor")
        screen = vm.read(FRAMED,len(screen))
        rr = tuple(struct.iter_unpack("<2i", vm.read(args["r4"],8*args["r5"])))
        need(rr == expect and vm.read(FRAMED-len(GUARD),len(GUARD)) == GUARD
             and vm.read(FRAMED+len(screen),len(GUARD)) == GUARD,
             "wrapper args differ from exact numeric run/guard")
        observed.append((rr,dict(type="polygon" if polygon else "line",
                                entry=hex(wrapper),store_count=len(rr),first_index=start,
                                next_scan_cursor=args["r12"],steps=vm.steps,
                                xy_sha256=hx(i32xy(rr)))))
        cursor = args["r12"]
    return observed

def stock_bulk(shared, f8, f5, vm, hdr, points, view):
    """Use the actual contiguous flag/anchor/projection/pen-up suffix."""
    setup_view, oracle = view
    def prefix(v):
        setup_view(v)
        v.put(f5.HEADER,hdr)
        v.put(f5.DISP,bytes(96))
    vm.run(b"",entry=0x104B8B8,stop_at=0x104B900,allowed=(0x104B8B8,0x104B8FE),
           abi=dict(r4=f5.V,r5=f5.HEADER,r6=f5.DISP),setup=prefix,budget=800,output_size=0)
    disp = bytearray(vm.read(f5.DISP,96))
    need(disp[0:4]==hdr[4:8] and disp[0x38]==hdr[0],"stock display prefix")
    prefix_steps=vm.steps
    # Start after allocator; the caller supplies private numerical storage,
    # not a pretend allocator result, COM object or GDI surface.
    struct.pack_into("<I",disp,8,FRAMED)
    raw = i32xy(points)
    def setup(v):
        prefix(v)
        v.put(f5.DISP,disp)
        v.put(WORLD,raw)
        v.put(FRAMED-len(GUARD),GUARD+b"\x64"*len(raw)+GUARD)
    vm.run(b"", entry=0x104B90A, stop_at=0x104B9B0, allowed=(0x104B90A,0x104B9AE),
           allowed_extra=f8.ROUTE,
           abi=dict(r8=f5.V,r10=WORLD,r11=f5.DISP,r12=f5.HEADER),
           setup=setup,budget=3000+1000*len(points),output_size=0)
    body = vm.read(FRAMED,len(raw))
    table = vm.read(f5.DISP,96)
    observed = tuple(struct.iter_unpack("<2i",body))
    check = tuple(map(oracle,points))
    need(observed==check,"bulk projection did not match independent viewport formula")
    need(vm.read(WORLD,len(raw))==raw and vm.read(FRAMED-len(GUARD),len(GUARD))==GUARD
         and vm.read(FRAMED+len(raw),len(GUARD))==GUARD,"bulk projection guard")
    poly = hdr[0] != 190
    need(struct.unpack_from("<I",table,4)[0] == poly,"stock shape branch differs")
    need(f5.PEN_UP == PEN_UP and f5.SCREEN_BREAK == SCREEN_BREAK,"pen-up constant revision")
    return table,observed,dict(prefix_steps=prefix_steps,continuous_bulk_steps=vm.steps,projection_bytes=len(body),
                               actual_stock_marker_count=observed.count(f5.SCREEN_BREAK),sha256=hx(body))

def count_changes(a,b):
    need(len(a)==len(b) and len(a)%2==0,"wrong RGB565 comparison buffers")
    return sum(x!=y for (x,),(y,) in zip(struct.iter_unpack("<H",a),struct.iter_unpack("<H",b),strict=True))

def render(shared, f8, f5, vm, lines, decoded, *, turn=0, zoom=1, pan=(0,0)):
    from native_polygon_010 import MAX_CONTOUR, polygon
    all_points = [p for _,_,_,row,_,_ in decoded for p in row if p!=f5.PEN_UP]
    view = view_config(shared,f8,all_points,turn,zoom,pan)
    initial = shared.background()
    plane=initial
    counts=Counter()
    rejected_join=None
    receipts=[]
    false_road_join=None
    # Explicit component layer order, not OEM scene schedule or palette.
    for i,raw,hdr,points,_,_ in sorted(decoded,key=lambda x:x[2][0]==190):
        table,projected,p=stock_bulk(shared,f8,f5,vm,hdr,points,view)
        poly=hdr[0]!=190
        if poly:
            style=(0,0)
        else:
            style,_=f5.style(vm,hdr,table)
        runs=dispatch(vm,f5,table,projected,style,polygon=poly)
        ink=shared.PALETTE[hdr[0]] if poly else shared.ROAD[hdr[2]]
        before=plane
        raster_count=0
        chunks=[]
        for rr,call in runs:
            if poly:
                plane,r=polygon(shared,lines,rr,plane,ink)
                raster_count+=r["pixel_stores"]
            else:
                for p0,p1 in zip(rr,rr[1:]):
                    plane,r=lines.line(p0,p1,shared.CLIP,plane,ink)
                    raster_count+=r["pixel_stores"]
            chunks.append(call)
        if poly and len(runs)>1 and rejected_join is None:
            merged=tuple(p for rr,_ in runs for p in rr)
            if len(merged)<=MAX_CONTOUR:
                wrong,wr=polygon(shared,lines,merged,before,ink)
                unequal=count_changes(wrong,plane)
                if unequal:
                    rejected_join=dict(row=i,shape_kind=hdr[0],joined_pixel_stores=wr["pixel_stores"],
                                       fragment_count=len(runs),different_pixels=unequal,
                                       same_input_other_than_pen_up=True)
        if not poly and len(runs)>1 and false_road_join is None:
            a,b=runs[0][0][-1],runs[1][0][0]
            wrong,wr=lines.line(a,b,shared.CLIP,plane,ink)
            unequal=count_changes(wrong,plane)
            if unequal:
                false_road_join=dict(row=i,additional_false_join_stores=wr["pixel_stores"],different_pixels=unequal)
        counts["polygon_stores" if poly else "line_stores"]+=raster_count
        counts["polygon_rows" if poly else "line_rows"]+=1
        counts["split_polygon_rows" if poly else "split_line_rows"]+=int(len(runs)>1)
        receipts.append(dict(row=i,kind=hdr[0],record_sha256=hx(raw),stock_projection=p,
                             wrapper_ingress=chunks,raster_stores=raster_count,
                             changed_pixels=count_changes(before,plane)))
    need(count_changes(initial,plane)>0,"no pixels written by actual stock procedures")
    png=shared.rgb565_png(plane)
    return dict(width=shared.W,height=shared.H,pitch=shared.PITCH,rotation_degrees=90*turn,
                numeric_zoom=zoom,pan_lattice=list(pan),plane_sha256=hx(plane),png_sha256=hx(png),
                changed_pixels=count_changes(initial,plane),stock_stores=dict(counts),
                incorrect_polygon_join_negative=rejected_join,incorrect_stroke_join_negative=false_road_join,rows=receipts),png

def run(repo,decoded,modules,*,benelux=None,held=None,area="pinned-cluster",qemu=None,qemu_data=None,
        private_png=None):
    stage=pinned_repo(repo)
    need((benelux is not None)!=(held is not None),"supply exactly one reviewed input")
    sys.path.insert(0,str(stage/"omega_absolute_009/atlas"))
    shared=importlib.import_module("stock_shared_plane_mf9")
    lines=shared.Lines(repo,decoded,modules)
    need(lines.r.original_rom["image_sha256"]==EXPECTED_ROM,"wrong addressed ROM")
    if held is not None:
        need(qemu is None and qemu_data is None,"held lane has no optical media")
        source,rows,f8,f5,vm=shared.held_rows(repo,modules,held,area=area)
        source["explicit_input_kind"]="held_009_pair"
    else:
        need(area=="pinned-cluster","area switch applies only to held input")
        from optical_extent_010 import original_rows
        source,rows,f8,f5,vm=original_rows(repo,stage,shared,decoded,modules,benelux,qemu,qemu_data)
    data,excluded=features(f5,vm,rows)
    need(len(data)>=3,"too few supported features for discrimination")
    main,png=render(shared,f8,f5,vm,lines,data)
    alt,_=render(shared,f8,f5,vm,lines,data,turn=1,zoom=1 if area=="pisochyn-core" else 2,pan=(5,-5))
    need(main["plane_sha256"]!=alt["plane_sha256"],"viewport contrast failed")
    if held is not None:
        oldfile="PISOCHYN-SHARED-PLANE-009.json" if area=="pisochyn-core" else "HELD-SHARED-PLANE-009.json"
        old=json.loads((stage/"omega_absolute_009"/"atlas"/oldfile).read_bytes())
        for p,f in ((main,"component_proof"),(alt,"alternate_component_proof")):
            need(p["plane_sha256"]==old[f]["final_plane_sha256"]
                 and p["png_sha256"]==old[f]["private_png_sha256"],
                 "original immutable held pixel oracle changed")
        source["same_predecessor_rgb565_and_png_bytes"]=True
    if private_png is not None:
        with private_png.open("xb") as f:
            f.write(png)
    alternate={k:v for k,v in alt.items() if k!="rows"}
    return dict(schema="omega010-fea-bulk-projection-stock-dispatch-v1",base=BASE,status=STATUS,
                rom_sha256=EXPECTED_ROM,source=source,features_within_scope=len(data),
                features_excluded_in_native_run_parser=excluded,
                plane=main,alternate=alternate,software_ddi_component=True,
                actual_system_surface=False,actual_atlas_frame=False,cid=False,
                live_cdfs_mount=False,actual_ce_file_handle=False,gate_promotions=[],
                rendering_scope="local numeric viewport, selected kinds and bounded exact records; lab layer order and ink")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for label in ("repo","decoded","modules"):
        p.add_argument(label,type=Path)
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument("--benelux",type=Path)
    group.add_argument("--held",type=Path)
    p.add_argument("--area",choices=("pinned-cluster","pisochyn-core"),default="pinned-cluster")
    p.add_argument("--qemu",type=Path)
    p.add_argument("--qemu-data",type=Path)
    p.add_argument("--private-png",type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
