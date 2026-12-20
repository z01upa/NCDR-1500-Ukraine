"""Stock FEA scale, multilevel neighbouring cells, anchors and RGB565 leaves.

Pinned original R2D PIO supplies selected directory and payload blocks. In
the disabled H26 lane an exact host FEA pair supplies the cells instead.
The view, ink and plane are explicit component arguments, never a live
system/GWES/CID surface. No author enabling or optical media is produced.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import importlib
import json
from pathlib import Path
import struct
import sys

from optical_media_011 import BASE, BNL, QEMU, STATUS, check_media, hx, need, plain, session, sha, stage_for

HEADER_BYTES=404
ROW=struct.Struct(">IIH")
MAX_CELL=65535
EXPECTED_ROM="ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
EXPECTED_PAIR_RECEIPT="7ba008dec810349ab1a9155248c4692b4cb746f2a608a087db309f26d810c292"
EXPECTED_SCALE=[0,0,0,0,1,1,1,2,2,3,3,3,3]
FIRST=(0,4,7,9)
SLOT_BITS=(1,2,4,8,1,2,4,1,2,1,2,4,8)
GEOMETRY_MAX=96
SEAM_LEVEL,SEAM_OLD_IDX=1,53586


@dataclass(frozen=True)
class Level:
    bounds: tuple
    pitch: tuple
    grid: tuple
    keys: tuple
    start: int
    end: int
    flags: int

    @property
    def count(self):
        return self.grid[0]*self.grid[1]

    @property
    def first_data(self):
        return self.start + ROW.size*(self.count+1)

    def tile(self,index):
        need(0<=index<self.count,"cell ordinal outside grid")
        nx,_=self.grid
        oy,ox=divmod(index,nx)
        x,y,X,Y=self.bounds
        dx,dy=self.pitch
        return (x+ox*dx,y+oy*dy,min(X+1,x+(ox+1)*dx),min(Y+1,y+(oy+1)*dy))

    def cells(self,bounds):
        # Geometry and end bound represent radii on a signed lattice. Tile
        # ownership uses west/south inclusive, east/north exclusive bounds.
        west,south,east,north=bounds
        need(west<east and south<north,"empty view envelope")
        x,y,X,Y=self.bounds
        if east<=x or north<=y or west>X or south>Y:
            return ()
        dx,dy=self.pitch
        nx,ny=self.grid
        left,right=max(0,(west-x)//dx),min(nx-1,(min(east-1,X)-x)//dx)
        low,high=max(0,(south-y)//dy),min(ny-1,(min(north-1,Y)-y)//dy)
        out=tuple(iy*nx+ix for iy in range(low,high+1) for ix in range(left,right+1))
        need(len(out)<=24,"view selection outside bounded component scope")
        return out


def header_levels(header,size):
    need(len(header)>=HEADER_BYTES and struct.unpack_from(">I",header,88)[0]==4 and
         size>=HEADER_BYTES,"wrong level header")
    starts=[struct.unpack_from(">I",header,172+j*76)[0] for j in range(4)]+[size]
    levels=[]
    need(starts[0]==HEADER_BYTES and all(a<b for a,b in zip(starts,starts[1:])),
         "noncontiguous or reversed catalogue")
    for i in range(4):
        at=100+76*i
        x,y,X,Y,dx,dy,nx,ny,flags,nk=struct.unpack_from(">10i",header,at)
        need(x<X and y<Y and 0<dx and 0<dy and 0<nx and 0<ny and nx*ny<=500000 and
             (nx-1)*dx<=X-x<=nx*dx and (ny-1)*dy<=Y-y<=ny*dy and nk==(4,3,2,4)[i],
             "inconsistent FEA grid")
        keys=struct.unpack_from(">"+str(nk)+"I",header,at+40)
        l=Level((x,y,X,Y),(dx,dy),(nx,ny),keys,starts[i],starts[i+1],flags)
        need(l.first_data<=l.end,"FEA catalogue exceeds level")
        levels.append(l)
    need(all(a<b for a,b in zip(sum((x.keys for x in levels),()),sum((x.keys for x in levels),())[1:])),
         "scale keys not ordered")
    return levels


def overlap(a,b):
    return a[0]<b[2] and b[0]<a[2] and a[1]<b[3] and b[1]<a[3]


@dataclass(frozen=True)
class View:
    name: str
    slot: int
    center: tuple
    extent: int
    turn: int=0

    @property
    def bit(self):
        return SLOT_BITS[self.slot]

    def envelope(self,w,h):
        # Include the extra sample at the truncation boundary on both axes.
        x,y=self.center
        rx,ry=(w//2+1,h//2+1) if not self.turn%2 else (h//2+1,w//2+1)
        a,b=((self.extent*rx+w-1)//w,(self.extent*ry+h-1)//h)
        return x-a,y-b,x+a+1,y+b+1

    def component_args(self, shared, f8, base):
        need(100<=self.extent<=100000 and self.turn in range(4),"unreviewed numeric viewport")
        # Reuse the exact O010 constructor without auto-fit. Numeric arguments
        # are anchored by symmetric dummy extrema; not submitted as vertices.
        need(not self.extent%4,"viewport extent must be exactly repeated")
        n=self.extent//4
        x,y=self.center
        result=base.view_config(shared,f8,((x-n,y-n),(x+n,y+n)),self.turn,1,(0,0))
        need(result[1](self.center)==(shared.W//2,shared.H//2),"expected explicit viewport center")
        return result


class CellReader:
    def __init__(self, header, size, intervals, stock_directory, stock_inflate, raw_cell):
        self.levels=header_levels(header,size)
        self.intervals=intervals
        self.stock_directory=stock_directory
        self.stock_inflate=stock_inflate
        self.raw_cell=raw_cell
        self.cached={}
        self.records={}

    def read(self,l,index):
        if (l,index) in self.cached:
            return self.cached[(l,index)]
        g=self.levels[l]
        need(0<=index<g.count,"requested tile outside level")
        off=g.start+ROW.size*index
        desc,ds=self.intervals(off,2*ROW.size,f"FEA L{l} cell {index} two directory records")
        current,following=(desc[:ROW.size],desc[ROW.size:])
        a,lenplain,n=ROW.unpack(current)
        end,next_logical,next_count=ROW.unpack(following)
        native=[self.stock_directory(current),self.stock_directory(following)]
        need(native==[ROW.unpack(current),ROW.unpack(following)],"stock directory rows differ")
        need(g.first_data<=a<=end<=g.end and
             ((end==a and not n and not lenplain) or (0<end-a<=lenplain and n>0)),
             "logical or packed FEA range")
        if index==g.count-1:
            need((end,next_logical,next_count)==(g.end,0,0),"wrong terminal row")
        packed=body=b""
        receipt=dict(l=l,cell=index,offset=a,packed_size=end-a,plain_size=lenplain,records=n,
                     two_directory_rows_actual_native=True,input_directory=ds)
        if n:
            packed,ps=self.intervals(a,end-a,f"FEA L{l} cell {index} payload")
            receipt["input_payload"]=ps
            if self.stock_inflate is not None and len(packed)!=lenplain:
                need(lenplain<=MAX_CELL and len(packed)<=32768,"outside audited stock DEFLATE ABI")
                body,dec=self.stock_inflate(packed,lenplain)
                receipt["native_inflate"]=dec
            else:
                body=self.raw_cell(packed,lenplain)
                receipt["native_inflate"]=None
            receipt.update(packed_sha256=hx(packed),plain_sha256=hx(body))
        self.cached[(l,index)]=(body,n)
        self.records[(l,index)]=receipt
        return body,n


def runtime(stage,repo,decoded,modules):
    sys.path.insert(0,str(stage/"omega_absolute_009/atlas"))
    shared=importlib.import_module("stock_shared_plane_mf9")
    lines=shared.Lines(repo,decoded,modules)
    need(lines.r.original_rom["image_sha256"]==EXPECTED_ROM,"wrong addressed original ROM")
    actual,f8,f5,vm,helpers=shared.context(repo,modules)
    need(actual==stage,"inconsistent repository/atlas stage")
    m3=sys.modules["native_atlas_mf3"]
    from cell_open import stock_parser, unpack_cell
    from atlas_fea_text_mf5 import label
    navi=modules/"NavigationRem.dll"
    directory=stock_parser(type(vm).__base__,plain(navi/"section_0.bin").read_bytes())
    selectors=helpers[0]
    def choose(header):
        result=selectors(m3,vm,header)
        need(result["mapping_count"]==39 and all(q["descriptor_by_slot"]==EXPECTED_SCALE
             for q in result["profiles"]),"unexpected original local scale selector")
        return result
    geometry=f5.decode_geometry
    textsec=plain(navi/"section_2.bin").read_bytes()
    base=importlib.import_module("atlas_pipeline_010")
    from native_polygon_010 import polygon
    return dict(shared=shared,lines=lines,f8=f8,f5=f5,vm=vm,read_rows=helpers[3],
                directory=directory,choose=choose,raw_cell=unpack_cell,geometry=geometry,
                label=label,base=base,polygon=polygon,m3=m3,textsec=textsec)


def tape(world):
    return b"".join(struct.pack("<2i",*xy) for xy in world)


def bbox(points):
    xx,yy=zip(*points,strict=True)
    return min(xx),min(yy),max(xx)+1,max(yy)+1


def select_records(env,reader,view,l,*,omit=()):
    s,f8,f5,vm,base=(env[n] for n in ("shared","f8","f5","vm","base"))
    g=reader.levels[l]
    needed=view.envelope(s.W,s.H)
    ids=g.cells(needed)
    need(bool(ids),"no reviewed numeric tiles in this camera")
    # Independent exhaustive test is cheap, and disqualifies a clamped/wrapped
    # row, a column-major guess, or a coordinate outside the descriptor.
    full=tuple(i for i in range(g.count) if overlap(needed,g.tile(i)))
    need(full==ids,"camera formula and exhaustive physical directory disagree")
    view_cfg=view.component_args(s,f8,base)
    project=view_cfg[1]
    select=[]
    labels=[]
    reject=Counter()
    skipped=0
    reviewed=0
    mask_controls={}
    for cell in ids:
        if cell in omit:
            skipped+=1
            continue
        data,n=reader.read(l,cell)
        reviewed+=n
        for i,(kind,flags,sub,count,x,y,mask,a,gat,b) in enumerate(env["read_rows"](data,n)):
            key=(cell,i)
            raw=data[a:b]
            if not mask&view.bit:
                reject["not_active_in_stock_slot"]+=1
                if reject["not_active_in_stock_slot"]==1 and not omit:
                    observed=env["m3"].mask_slots(vm,raw,env["textsec"])
                    need(observed["slot_bits"][view.slot]==view.bit and
                         observed["tested_all_profile_slots"][view.slot] is False,"stock visibility negative")
                    mask_controls["first_hidden"]={"row_sha256":hx(raw),"slot":view.slot,"proof":observed}
                continue
            if kind==195 and flags==7 and 1<=count<=6 and 1<=len(raw[17:gat-a].rstrip(b"\0 "))<=34:
                # Original type195 is independent absolute BE XY, not the
                # stroke codec. Object text remains native; candidate anchor
                # comes from the actual normalized header fed to projection.
                if not overlap(needed,(x,y,x+1,y+1)):
                    reject["label_outside_numeric_view"]+=1
                    continue
                labels.append((key,raw,view.bit,(x,y),data[gat:b]))
                continue
            poly=kind in s.PALETTE and flags==3
            line=kind==190 and flags==2 and sub&255 in (0,1,2)
            if not (poly or line):
                reject["other_kind_or_style"]+=1
                continue
            if not 2<=count<=GEOMETRY_MAX:
                reject["outside_audited_vertex_count"]+=1
                continue
            points=env["geometry"](data[gat:b],count).display
            allxy=[p for p in points if p!=f5.PEN_UP]
            if not allxy or not overlap(needed,bbox(allxy)):
                reject["geometry_outside_numeric_view"]+=1
                continue
            runs=base.split_vertices(points,f5.PEN_UP)
            if not all((3 if poly else 2)<=len(rr)<=GEOMETRY_MAX for _,rr in runs):
                reject["outside_verified_segment_length"]+=1
                continue
            lo,hi=(-100,187) if poly else (-400,400)
            if not all(lo<=t<=hi for xy in allxy for t in project(xy)):
                reject["outside_audited_raster_fixed_point_range"]+=1
                continue
            select.append((key,raw,view.bit,points))
    need(reviewed==sum(reject.values())+len(select)+len(labels),"record accounting")
    return dict(ids=ids,selected=select, labels=labels, reasons=dict(reject),checked=reviewed,
                skipped=skipped, view=view_cfg,masks=mask_controls)


def native_anchors(env, view, view_cfg, labels):
    vm,f8,f5=(env[n] for n in ("vm","f8","f5"))
    setup,expect=view_cfg
    rows=[]
    for key,raw,bit,host,wire in labels:
        hdr,g,sh=f5.stop_before_allocation(vm,raw,bit)
        point=struct.unpack_from("<2i",hdr,8)
        need(point==host and hdr[0]==195,"stock label anchor differs from physical header")
        obj,_,text_proof=env["label"](vm,raw,bit)
        # This explicitly projects the *native header anchor*. The separate
        # recorded absolute geometry is not decoded as a road or used as a
        # substitute if it disagrees with that anchor.
        points=tuple(struct.iter_unpack(">2i",wire))
        vm.run(struct.pack("<2i",*point),entry=0x104BBB4,allowed=(0x104BBB4,0x104BE78),
               allowed_extra=f8.ROUTE,abi=dict(r4=f8.V,r5=f8.NODE,r6=f8.OUT),
               setup=setup,budget=2500,output_size=8)
        xy=struct.unpack("<2i",vm.read(f8.OUT,8))
        need(xy==expect(point) and vm.regs()["r0"]==0,"native label anchor projection")
        rows.append(dict(cell=key[0],row=key[1],record_sha256=hx(raw),label_object_sha256=hx(obj),
                         anchor_projection_steps=vm.steps,projected_anchor_sha256=hx(tape([xy])),
                         absolute_point_count=len(points),all_absolute_points_equal_to_header_anchor=bool(points)
                         and all(p==point for p in points),label_proof=text_proof))
    return rows


def render_scene(env,reader,view,l,*,omit=(),draw=True):
    s,f8,f5,vm,base,lines=(env[n] for n in ("shared","f8","f5","vm","base","lines"))
    chosen=select_records(env,reader,view,l,omit=omit)
    labels=native_anchors(env,view,chosen["view"],chosen["labels"]) if draw else []
    initial=plane=s.background()
    rows=[]
    by_cell=Counter()
    for key,raw,bit,host in sorted(chosen["selected"],key=lambda q:q[1][0]==190) if draw else ():
        hdr,g,norm_steps=f5.stop_before_allocation(vm,raw,bit)
        n,=struct.unpack_from("<I",hdr,4)
        points,decoded=f5.stock_xy(vm,raw[g:],n,hdr)
        need(points==host,"candidate mask/geometry differs from actual native decode")
        tab,screen,projected=base.stock_bulk(s,f8,f5,vm,hdr,points,chosen["view"])
        poly=hdr[0]!=190
        style=(0,0) if poly else f5.style(vm,hdr,tab)[0]
        runs=base.dispatch(vm,f5,tab,screen,style,polygon=poly)
        ink=s.PALETTE[hdr[0]] if poly else s.ROAD[hdr[2]]
        moved=0
        before=plane
        for rr,_ in runs:
            if poly:
                plane,trace=env["polygon"](s,lines,rr,plane,ink)
                moved+=trace["pixel_stores"]
            else:
                for p0,p1 in zip(rr,rr[1:]):
                    plane,trace=lines.line(p0,p1,s.CLIP,plane,ink)
                    moved+=trace["pixel_stores"]
        changed=base.count_changes(before,plane)
        by_cell[key[0]]+=moved
        rows.append(dict(cell=key[0],row=key[1],wire_kind=hdr[0],record_sha256=hx(raw),
                         native_normalization_steps=norm_steps,
                         actual_stock_coordinate_sha256=decoded["stock_xyz_sha256"],
                         projected_sha256=projected["sha256"],
                         actual_wrapper_run_sizes=[len(rr) for rr,_ in runs],
                         pixel_stores=moved,changed_since_prior_row=changed))
    row=dict(camera_name=view.name,slot=view.slot,slot_bit=view.bit,level=l,camera_turn=90*view.turn,
             nominal_scale_key=reader.levels[l].keys[view.slot-FIRST[l]],numeric_extent=view.extent,
             cell_ordinals=list(chosen["ids"]),all_source_records=chosen["checked"],omitted_cells=list(omit),
             culling_counts=chosen["reasons"],actual_native_mask_contrast=chosen["masks"],
             selected_geometry_rows=len(chosen["selected"]),rendered_label_glyphs=0,
             stock_label_anchors=labels,lab_plane_changed_pixels=base.count_changes(initial,plane),
             stock_stores_by_cell=dict(sorted(by_cell.items())),rows=rows,plane_sha256=hx(plane),
             png_sha256=hx(s.rgb565_png(plane)))
    return row,plane


def open_original_views(env,stage,decoded,iso,qemu,qemu_data):
    from optical_extent_010 import lookup, cdfs_read, inflate_with_native_provenance
    sys.path[:0]=[str(stage/"genesis_001"),str(stage/"h22_process")]
    from native_physical import vm_support
    from physical_witness import StockISO
    make_cdfs,make_inflate,unpack_zmember,_,out,stack=vm_support(stage,stage/"one_road",decoded)
    from optical_media_011 import BLOCKS
    shared=env["shared"]
    with session(stage,iso,qemu,qemu_data) as dev, check_media(iso).open("rb") as file:
        host=StockISO(file)
        known=host.entries(host.entries(host.root)["DB"])
        # These calls also give exact physical offsets to stock windows below.
        fea,mp0,zone=lookup(dev.read,BLOCKS)
        need(known["BNLZ.FEA"][1:3]==(fea.lba,fea.size) and known["BNLZ.MP0"][1:3]==(mp0.lba,mp0.size)
             and hx(host.file(known["BNLZ.FEA"]))==shared.ORIG_FEA,
             "optical resource extent/independent exact whole file identity")
        cfg,cfg_trace=cdfs_read(make_cdfs,out,stack,dev.read,host,zone,0,zone.size,"ZONE.CFG")
        need(cfg.split()[-1][15:16]==b"3","unexpected FEA mode")
        def intervals(at,n,label):
            return cdfs_read(make_cdfs,out,stack,dev.read,host,fea,at,n,label)
        head,head_trace=intervals(0,HEADER_BYTES,"FEA header and four LOD descriptors")
        need(head.startswith(b"(*$SIEMENS&^)") and head[64:66]==b"08","not exact stock FEA")
        pick=env["choose"](head)
        reader=CellReader(head,fea.size,intervals,env["directory"],
                          lambda buf,n:inflate_with_native_provenance(make_inflate,unpack_zmember,out,stack,buf,n),
                          env["raw_cell"])
        # A real L1 east-west seam. All new scale cameras use this same
        # source-derived center except the declared pan/rotation contrast.
        west,south,east,north=reader.levels[SEAM_LEVEL].tile(SEAM_OLD_IDX)
        center=(east,(south+north)//2)
        scopes=(View("detail",1,center,2500),View("street-seam",5,center,6500),
                View("district",8,center,24000),View("region",10,center,80000),
                View("street-seam-pan-rotate",5,(center[0]+400,center[1]+500),6500,1))
        frames={}
        for view in scopes:
            level=pick["profiles"][0]["descriptor_by_slot"][view.slot]
            row,plane=render_scene(env,reader,view,level)
            frames[view.name]=(row,plane)
        decision,plane=frames["street-seam"]
        left,right=SEAM_OLD_IDX,SEAM_OLD_IDX+1
        need(left in decision["cell_ordinals"] and right in decision["cell_ordinals"],
             "control viewport did not cross real L1 seam")
        reduced,stale=render_scene(env,reader,scopes[1],SEAM_LEVEL,omit=(right,))
        different=env["base"].count_changes(plane,stale)
        need(different>0,"dropping eastern tile did not discriminate")
        need(frames["street-seam-pan-rotate"][0]["plane_sha256"]!=decision["plane_sha256"],
             "pan/rotation produced duplicate scene")
        need(any(r["stock_label_anchors"] for r,p in frames.values()) and
             sum(r["lab_plane_changed_pixels"]>0 for r,p in frames.values())>=3,
             "no discriminating multilevel RGB565 and label anchors")
        transport=dev.end()
    return dict(source_sha256=BNL,transport=transport,fea_sha256=shared.ORIG_FEA,fea_lba=fea.lba,
                qemu_binary_sha256=QEMU,resource_header_sha256=hx(head),input_zone=cfg_trace,
                input_header=head_trace,physical_directory_and_cells=list(reader.records.values()),
                profiles_used_for_spatial_selection=pick["profiles"][0],
                views=[r for r,p in frames.values()],stock_rows_take_only_exact_original_bytes=True,
                east_tile_omission_negative=dict(eastern_cell=right,remaining_source_records=reduced["all_source_records"],
                                                 omitted_source_records=decision["all_source_records"]-reduced["all_source_records"],
                                                 different_pixels=different,negative_sha256=reduced["plane_sha256"],
                                                 without_east_is_wrong=True)),frames


def bind_held(shared,held):
    paths=[plain(held/name) for name in ("GRAPH-DISPLAY.NON_DRIVABLE.fealab",
      "GEO-BASIS.NON_DRIVABLE.mp0lab","GRAPH-DISPLAY-RECEIPT.json")]
    blob=paths[0].read_bytes()
    need(hx(blob)==shared.FEA and not any(blob[:88]) and sha(paths[1])==shared.MP0
         and sha(paths[2])==EXPECTED_PAIR_RECEIPT,"held resources are not the exact disabled H26 pair")
    return blob


def open_held_views(env,stage,held):
    shared=env["shared"]
    blob=bind_held(shared,held)
    sys.path.insert(0,str(stage/"omega_absolute_006"))
    from fea_verify_mf6 import verify
    _,_,oracle=verify(blob)
    need(oracle["all_record_bytes_consumed"],"original held independent readback")
    def intervals(a,n,label):
        need(0<=a and 0<=n<=len(blob)-a,"invalid disabled FEA seek")
        raw=blob[a:a+n]
        return raw,dict(offset=a,bytes=n,sha256=hx(raw),read_only_lab_host_file=True)
    head,ht=intervals(0,HEADER_BYTES,"held descriptor")
    picks=env["choose"](head)
    reader=CellReader(head,len(blob),intervals,env["directory"],None,env["raw_cell"])
    # These are small *numeric* control windows, not city coverage. Different
    # supported scale slots are independently selected and projected.
    schools=(
        View("kharkiv-street",5,(3623000,4999000),400),
        View("kharkiv-district",7,(3623000,4999000),640,1),
        View("kharkiv-100000",10,(3623000,4999000),640),
        View("kharkiv-200000-empty-mask-negative",11,(3623000,4999000),640),
        View("pisochyn-street",5,(3610000,4996000),800),
        View("pisochyn-district",7,(3610000,4996000),1400),
        View("pisochyn-100000",10,(3610000,4996000),1600,1),
    )
    frames={}
    for view in schools:
        level=picks["profiles"][0]["descriptor_by_slot"][view.slot]
        frames[view.name]=render_scene(env,reader,view,level)
    negative=frames["kharkiv-200000-empty-mask-negative"][0]
    need(negative["lab_plane_changed_pixels"]==negative["selected_geometry_rows"]==0 and
         frames["kharkiv-100000"][0]["lab_plane_changed_pixels"]>0,
         "stock coarse slot negative did not discriminate")
    need(frames["kharkiv-street"][0]["lab_plane_changed_pixels"]>0 and
         any(r["lab_plane_changed_pixels"]>0 for name,(r,p) in frames.items() if name.startswith("pisochyn")),
         "missing independent local held frames")
    return dict(graph_sha256=shared.MP0,fea_sha256=shared.FEA,pair_receipt_sha256=EXPECTED_PAIR_RECEIPT,
                non_drivable_magic_preserved=True, source="exact disabled held host lane",
                header=ht,actual_stock_scale_profile=picks["profiles"][0],
                complete_input_fea_independent_readback=oracle,
                physical_directory_and_cells=list(reader.records.values()),
                views=[row for row,_ in frames.values()],
                large_cell_inflate_via_explicit_host_reader_not_stock=True,
                coarse_mask_does_not_create_missing_roads=True),frames


def run(repo,decoded,modules,original=None,qemu=None,qemu_data=None,held=None,private_png_dir=None):
    need(original is not None or held is not None,"supply exact original or held pair")
    need((original is not None)==(qemu is not None)==(qemu_data is not None),
         "original needs both pinned QEMU executable and data; held-only uses neither")
    stage=stage_for(repo)
    env=runtime(stage,repo,decoded,modules)
    if held:
        bind_held(env["shared"],held)  # stop before optics on a mixed pair
    original_report=None
    frames={}
    if original:
        original_report,frames=open_original_views(env,stage,decoded,original,qemu,qemu_data)
    held_report=None
    if held:
        held_report,extra=open_held_views(env,stage,held)
        frames.update(extra)
    if private_png_dir:
        need(private_png_dir.parent.is_dir(),"require a pre-existing private output parent")
        private_png_dir.mkdir(mode=0o700,exist_ok=False)
        for name,(row,plane) in frames.items():
            data=env["shared"].rgb565_png(plane)
            need(hx(data)==row["png_sha256"],"PNG data drifted")
            with (private_png_dir/(name+".private.png")).open("xb") as f:
                f.write(data)
    return dict(schema="omega011-scale-addressed-optical-atlas-component-v1",base=BASE,status=STATUS,
                original=original_report,held=held_report,all_levels_sampled_original=original is not None,
                actual_scale_chosen_on_stock_descriptor=True,layer_ink_and_draw_order_laboratory=True,
                stock_glyph_draw=False,gfx_or_gwes_surface_created=False,
                live_atlas_frame=False,cid=False,oem_headers_patched=False,
                live_file_service=False,cdfs_mounted=False,iso_created=False,gates_promoted=[])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for a in ("repo","decoded","modules"):
        p.add_argument("--"+a,type=Path,required=True)
    for a in ("original","qemu","qemu-data","held"):
        p.add_argument("--"+a,type=Path)
    p.add_argument("--private-png-dir",type=Path)
    try:
        print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
    except (ValueError,OSError,RuntimeError) as e:
        sys.exit("OMEGA 011 BLOCKED: "+str(e))


if __name__=="__main__":
    main()
