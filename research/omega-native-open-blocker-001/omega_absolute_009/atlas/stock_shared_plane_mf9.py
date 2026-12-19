"""Compose several exact FEA records on one private offscreen RGB565 plane.

This is a component integration, not the unpublished Atlas system surface.
Stock record decoding, projection, path spans and line pixels are chained
using checked explicit argument buffers; no graphics object is furnished.
"""
from __future__ import annotations
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import zlib

from stock_offscreen_line_mf9 import (BASE, TREE, W,H,PITCH,GUARD,INK, BACK,
                                         Lines, background, need, hx, raster08)

FEA="26f07286a00963867ea1ed057cc3c73ca1532f47c7c5ea0a9b22136ed78b8119"
MP0="d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
ORIG_FEA="dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b"
ORIG_LEVEL, ORIGINAL_CELL=1,53586
PALETTE={14:0x6b87,90:0x094c,95:0x3be7,125:0x2a8f}
ROAD=(0xbd96,0xe6da,0xfbe0)
CLIP=(0,0,W,H)

def png_chunk(name,data):
    return struct.pack('>I',len(data))+name+data+struct.pack('>I',zlib.crc32(name+data)&0xffffffff)

def rgb565_png(data):
    """Serialize existing bytes only. PNG row 0 is the top native row."""
    need(len(data)==H*PITCH,'incorrect framebuffer extent')
    scan=bytearray()
    for y in range(H):
        scan.append(0)
        for (rgb,) in struct.iter_unpack('<H',data[y*PITCH:y*PITCH+W*2]):
            scan.extend(((rgb>>11)*255//31,((rgb>>5)&63)*255//63,(rgb&31)*255//31))
    return (b'\x89PNG\r\n\x1a\n'+png_chunk(b'IHDR',struct.pack('>2I5B',W,H,8,2,0,0,0))+
            png_chunk(b'IDAT',zlib.compress(scan,9))+png_chunk(b'IEND',b''))

def view_vertices(vm,points,anchor,extent,f8,pan=(0,0),turn=0,mag=1):
    need(0<=turn<=3 and mag in (1,2),'unreviewed numeric view')
    cx,cy=tuple(a+b for a,b in zip(anchor,pan,strict=True)); extent=max(16,extent//mag)
    cos,sin=((32768,0),(0,32768),(-32768,0),(0,-32768))[turn]
    ox,oy=W//2,209-H//2
    def init(v):
        arg=bytearray(64)
        arg[0x20:0x28]=struct.pack('<II',f8.WND,f8.D)
        arg[0x3c:]=struct.pack('<I',f8.ROT)
        v.put(f8.V,arg)
        v.put(f8.D,struct.pack('<4i',extent,extent,cx,cy))
        v.put(f8.ROT,struct.pack('<6i',0,0,cos,sin,ox,oy))
        v.put(f8.WND,struct.pack('<4i',oy,ox,H,W))
    px=[];s=0
    def tz(z):return (1 if z>=0 else -1)*(abs(z)//extent)
    for x,y in points:
        vm.run(struct.pack('<2i',x,y),entry=0x104bbb4,allowed=(0x104bbb4,0x104be78),
                  allowed_extra=f8.ROUTE,abi=dict(r4=f8.V,r5=f8.NODE,r6=f8.OUT),
                  setup=init,budget=2500,output_size=8)
        actual=struct.unpack('<2i',vm.read(f8.OUT,8))
        dx,dy=tz((x-cx)*W),tz((y-cy)*H)
        rx,ry=((dx,dy),(-dy,dx),(-dx,-dy),(dy,-dx))[turn]
        need(actual==(ox+rx,209-oy-ry) and vm.regs()['r0']==0,'native projection mismatched integer oracle')
        px.append(actual);s+=vm.steps
    return tuple(px),s,init

def polygon(lines, points, plane, ink):
    m=lines.g;r=lines.r
    contours=(tuple((x*16,y*16) for x,y in points),)
    need(3<=len(points)<=32 and len(plane)==PITCH*H and all(-1600<=v<=3000 for p in contours[0] for v in p),
         'unreviewed polygon ABI')
    segs=tuple((a,b) for c in contours for a,b in zip(c,c[1:]+c[:1]))
    ctx=struct.pack('<8I',m.EDGES,0,0,0,len(segs)+1,0,0,0)
    area=b'\xb6'*(52*(len(segs)+1))
    asteps=0
    for (x,y),(X,Y) in segs:
        def edge(v):
            v.put(m.CTX,ctx);v.put(m.EDGES,area);v.put(r.stack+16,struct.pack('<i',Y))
        r.call(dict(r4=m.CTX,r5=x,r6=y,r7=X),m.EDGE[0],m.EDGE,edge,
               ((m.CTX,m.CTX+len(ctx)),(m.EDGES,m.EDGES+len(area))),
               extra=(m.MATH,(0x1fbf638,0x1fbf6ec),(0x1fc3b60,0x1fc3c40)))
        ctx=r.vm.read(m.CTX,len(ctx));area=r.vm.read(m.EDGES,len(area));asteps+=r.vm.steps
    args=bytearray(72)
    for off,word in ((4,m.DST),(32,ink),(40,0xf0f0)):struct.pack_into('<I',args,off,word)
    def style(v):
        v.put(m.DST,struct.pack('<4I',0,m.PIX,PITCH,4));v.put(m.PARMS,args)
    r.call(dict(r4=m.PARMS),m.PICK[0],m.PICK,style,((m.PARMS,m.PARMS+4),))
    selected=r.vm.read(m.PARMS,4)
    need(struct.unpack('<I',selected)[0]==m.FILL[0],"wrong RGB565 selector")
    args[:4]=selected
    def setup(v):
        style(v);v.put(m.CTX,ctx);v.put(m.EDGES,area);v.put(m.CLIP,struct.pack('<4i',*CLIP))
        v.put(m.PIX-len(GUARD),GUARD+plane+GUARD)
    receipts=r.call(dict(r4=m.CTX,r5=m.PARMS,r6=m.CLIP,r7=0),m.SCAN[0],m.SCAN,setup,
                        ((m.CTX,m.CTX+len(ctx)),(m.EDGES,m.EDGES+len(area)),(m.PARMS+20,m.PARMS+24),
                         (m.PIX,m.PIX+len(plane))),extra=(m.FILL,),
                         watches=((m.PIX,m.PIX+len(plane),'actual RGB565 scan converter'),))
    expected=bytearray(plane)
    coords=[]
    for w in receipts:
        off=w["addr"]-m.PIX;y,x2=divmod(off,PITCH)
        need(0<=y<H and 0<=x2//2<W and x2%2==0 and w['size']==2 and w['value']==ink and
             w['before']==struct.unpack_from('<H',expected,off)[0],"unaligned or out-of-surface raster")
        struct.pack_into('<H',expected,off,ink);coords.append((x2//2,y))
    need(coords==sorted(m.oracle(contours,CLIP),key=lambda p:(p[1],p[0])),
         "independent full polygon winding mask disagrees")
    got=r.vm.read(m.PIX,len(plane))
    need(got==bytes(expected) and r.vm.read(m.PIX-len(GUARD),len(GUARD))==GUARD and
         r.vm.read(m.PIX+len(plane),len(GUARD))==GUARD,"raster/guards mismatch")
    return got,dict(edge_steps=asteps,scan_steps=r.vm.steps,pixel_stores=len(receipts))

def context(repo,modules):
    stage=repo/TREE
    g=raster08(repo)
    sys.path.insert(0,str(stage/'omega_absolute_008/atlas'))
    import stock_fea_polygon_mf8 as f8
    for n,pin in f8.PINS.items():
        need(hx((stage/n).read_bytes())==pin,'wrong exact Atlas helper')
    sys.path.insert(0,str(stage/'omega_absolute_005'))
    import atlas_fea_paths_mf5 as f5
    m3,*rest=f5.load(repo)
    vm,_=m3.runtime(repo,modules)
    return stage,f8,f5,vm,rest

def original_rows(repo,decoded,modules,bnl):
    stage,f8,f5,vm,rest=context(repo,modules)
    _,from_iso,cells,records,fea,reader,iso_pins=rest
    raw=from_iso('7184',bnl)
    need(hx(raw)==ORIG_FEA,'not pinned original FEA')
    cell=next(x for x in cells(raw,fea(reader(raw),len(raw))['levels'][ORIG_LEVEL]) if x[0]==ORIGINAL_CELL)
    i,a,z,p,n=cell
    sys.path[:0]=[str(stage/'genesis_001'),str(stage/'h22_process')]
    from native_physical import vm_support
    _,make_stream,unpack_zmember,_,out,stack=vm_support(stage,stage/'one_road',decoded)
    packed=raw[a:z]
    need(len(packed)<len(p),'original controlled cell was not independently compressed')
    dc=unpack_zmember(make_stream,out,stack,packed,len(p))
    need(dc['output_sha256']==hx(p) and dc['packed_sha256']==hx(packed),'native cell inflation not equal')
    both=[];skipped=Counter()
    for ri,(k,f,sub,count,x,y,mask,start,at,end) in enumerate(records(p,n)):
        if (k in PALETTE and f==3 and mask&1 and 3<=count<=22) or (k==190 and f==2 and mask&1 and 2<=count<=10 and sub&255 in (0,1,2)):
            both.append((ri,p[start:end],mask))
        else:skipped[f'{k}/{f}']+=1
    return dict(iso_sha256=iso_pins['7184'],fea_sha256=ORIG_FEA,cell=i,level=ORIG_LEVEL,
                stored_bytes=len(packed),native_cell=dc,source_records=n,excluded_record_kinds=dict(skipped)),both,f8,f5,vm

def held_rows(repo,modules,held,area='pinned-cluster'):
    stage,f8,f5,vm,_=context(repo,modules)
    d=(held/'GRAPH-DISPLAY.NON_DRIVABLE.fealab').read_bytes()
    mp=(held/'GEO-BASIS.NON_DRIVABLE.mp0lab').read_bytes()
    receipt=json.loads((held/'GRAPH-DISPLAY-RECEIPT.json').read_bytes())
    need(hx(d)==FEA and hx(mp)==MP0 and receipt['status']=='BLOCKER 001 / NO_GO' and not receipt['any_navigation_permission']
         and receipt['artifacts']['GRAPH-DISPLAY.NON_DRIVABLE.fealab']['sha256']==FEA
         and receipt['artifacts']['GEO-BASIS.NON_DRIVABLE.mp0lab']['sha256']==MP0,
         'source graph and FEA do not exactly match held profile')
    sys.path.insert(0,str(stage/'omega_absolute_006'))
    from fea_verify_mf6 import verify
    rows,_,_=verify(d)
    if area=='pisochyn-core':
        # The same rectangular numeric extent as published 007
        # osm-controls/pisochyn.config.json, rescaled from e7 to FEA e5.
        cfg=(stage/'omega_absolute_007/osm-controls/pisochyn.config.json').read_bytes()
        need(hx(cfg)=="9fd896d105a09e42665ebaa3fc3e04b11bbe0f4d251218e88f30de4114f2b37f",
             'wrong previously reviewed Pisochyn core control bounds')
        rawbb=json.loads(cfg)['bbox_e7']
        need(all(s%100==0 for s in rawbb),'nonintegral FEA selection extent')
        bb=tuple(x//100 for x in rawbb)
        use=[r for r in rows if r.level==1 and r.kind==190 and r.mask&1 and
             sum(map(len,r.points))<=12 and all(bb[0]<=x<=bb[2] and bb[1]<=y<=bb[3]
                                 for stroke in r.points for x,y in stroke)]
        need(len(use)==8 and {r.cell for r in use}=={0},"fixed local Pisochyn control mismatch")
        return dict(fea_sha256=FEA,graph_sha256=MP0,cell=0,level=1,
                    source_records=sum(r.level==1 and r.cell==0 for r in rows),
                    source_candidate_context=receipt['candidate_context_sha256'],
                    declared_bounded_area=area,not_municipal_boundary=True,local_bounds_e5=bb),[
                        (r.index,r.raw,r.mask) for r in use],f8,f5,vm
    need(area=='pinned-cluster','unreviewed held selection')
    count=Counter(r.cell for r in rows if r.level==1 and r.kind==190 and r.mask&1 and sum(map(len,r.points))<=12)
    with_break=next(r.cell for r in rows if r.level==1 and r.kind==190 and r.mask&1 and
                    count[r.cell]>=7 and 2<=len(r.points)<=3 and sum(map(len,r.points))<=12)
    bounded=[r for r in rows if r.level==1 and r.cell==with_break and
             r.kind==190 and r.mask&1 and sum(map(len,r.points))<=12]
    seed=next(r for r in bounded if len(r.points)>1)
    def points(r):
        return [xy for stroke in r.points for xy in stroke]
    c=tuple((max(v)+min(v))//2 for v in zip(*points(seed)))
    extent=max(max(v)-min(v) for v in zip(*points(seed)))
    need(0<extent<2000,"unexpected source cluster extent")
    both=[(r.index,r.raw,r.mask) for r in bounded if all(
        max(abs(x-c[0]),abs(y-c[1]))<=2*extent for x,y in points(r))][:24]
    need(7<=len(both)<=24 and len(set(x[0] for x in both))==len(both) and
         seed.index in {v[0] for v in both},'author bounded provenance')
    return dict(fea_sha256=FEA,graph_sha256=MP0,cell=with_break,level=1,
                source_records=sum(r.level==1 and r.cell==with_break for r in rows),
                source_candidate_context=receipt['candidate_context_sha256'],selected_multistroke_anchor_row=seed.index,selection_radius_lattice=extent*2),both,f8,f5,vm

def compose(lines,f8,f5,vm,mat, *, pan=(0,0),turn=0,mag=1):
    native=[]; unsupported=[]
    for idx,row,mask in mat:
        h,k,st=f5.stop_before_allocation(vm,row,mask&-mask)
        cnt,=struct.unpack_from('<I',h,4)
        XY,receipt=f5.stock_xy(vm,row[k:],cnt,h)
        runs=f5.runs(XY)
        if h[0] in PALETTE and (len(runs)!=1 or len(runs[0])<3):
            unsupported.append(dict(row=idx,record_sha256=hx(row),reason="multiple or short original contours; never join",
                                    observed_native_stroke_sizes=list(map(len,runs))))
            continue
        native.append((idx,row,h,runs,receipt,st))
    allxy=[xy for _,_,_,runs,_,_ in native for run in runs for xy in run]
    extent=2*max(max(a)-min(a) for a in zip(*allxy))
    anchor=tuple((max(a)+min(a))//2 for a in zip(*allxy))
    need(0<extent<1600000,"unreviewed shared viewport extent")
    plane=background()
    layers=[]; bridge_negative=None
    # This is the deliberately declared component layer order, not the
    # undiscovered live Atlas style schedule. Preserve order within each kind.
    for idx,row,h,runs,receipt,st in sorted(native,key=lambda x:x[2][0]==190):
        typ=h[0]; pixel_runs=[];steps=0
        for chain in runs:
            screen,ss,ini=view_vertices(vm,chain,anchor,extent,f8,pan=pan,turn=turn,mag=mag)
            steps+=ss;pixel_runs.append(screen)
        before=plane
        if typ in PALETTE:
            plane,rr=polygon(lines,pixel_runs[0],plane,PALETTE[typ])
            raster=rr['pixel_stores']; details=dict(rr,stock_poly_classification=f8.stock_shape_class(vm,h,SimpleNamespace(init=ini),pixel_runs[0]))
        else:
            obj=f5.display_prefix(vm,h)
            sty,ssty=f5.style(vm,h,obj)
            # True path dispatch is checked only on projected non-sentinel
            # sequences. The road leaf draws one segment per separate run.
            framed=[]
            for chain in pixel_runs:
                if framed: framed.append(f5.SCREEN_BREAK)
                framed.extend(chain)
            disp=f5.consume_runs(vm,obj,sty,tuple(framed))
            rr=[]
            for chain in pixel_runs:
                for a,b in zip(chain,chain[1:]):
                    plane,s=lines.line(a,b,CLIP,plane,ROAD[h[2]])
                    rr.append(s)
            raster=sum(s['pixel_stores'] for s in rr)
            if bridge_negative is None and len(pixel_runs)>1:
                a,b=pixel_runs[0][-1],pixel_runs[1][0]
                joined,neg=lines.line(a,b,CLIP,plane,ROAD[h[2]])
                delta=sum(a!=b for a,b in zip(struct.iter_unpack('<H',plane),struct.iter_unpack('<H',joined),strict=True))
                if delta:
                    bridge_negative=dict(changed_pixels_if_illegitimately_joined=delta,
                                         row=idx,incorrect_merged_plane_sha256=hx(joined),isolated_raster=neg)
            details=dict(native_fea_style=sty,style_steps=ssty,sh4_dispatch=disp,
                         segment_raster_summaries=rr,retained_stroke_boundaries=len(pixel_runs)-1)
        layers.append(dict(row=idx,record_sha256=hx(row),kind=typ,native_header_steps=st,native_geometry=receipt,
                           viewport_steps=steps,stroke_sizes=list(map(len,pixel_runs)),native_stores=raster,
                           before_sha256=hx(before),after_sha256=hx(plane),
                           changed_pixels=sum(a!=b for a,b in zip(struct.iter_unpack('<H',before),struct.iter_unpack('<H',plane),strict=True)),
                           details=details))
    changed=sum(a!=b for a,b in zip(struct.iter_unpack('<H',plane),struct.iter_unpack('<H',background()),strict=True))
    need(changed>0 and sum(x['native_stores']>0 for x in layers)>=3,"non-discriminating shared plane")
    png=rgb565_png(plane)
    return dict(width=W,height=H,stride=PITCH,final_plane_sha256=hx(plane),private_png_sha256=hx(png),unsupported_native_rows=unsupported,
                pen_up_negative=bridge_negative,local_final_changed_pixels=changed, before_background_sha256=hx(background()),layers=layers,
                limited_style='caller RGB565 palette and layer order; stock numerical DDI routines',
                native_continuous_atlas=False,actual_cid=False,partial_source_layer_only=True),png

def run(repo,decoded,modules,bnl=None,held=None,private_png=None,held_area='pinned-cluster'):
    need((bnl is not None)!=(held is not None),'provide exactly one pinned source')
    lines=Lines(repo,decoded,modules)
    if bnl is not None:
        need(held_area=='pinned-cluster','this area requires held input')
        src,mat,f8,f5,vm=original_rows(repo,decoded,modules,bnl)
    else:
        src,mat,f8,f5,vm=held_rows(repo,modules,held,area=held_area)
    proof,png=compose(lines,f8,f5,vm,mat)
    altmag=1 if held_area=="pisochyn-core" else 2
    alternate,_=compose(lines,f8,f5,vm,mat,turn=1,mag=altmag,pan=(5,-5))
    need(alternate['final_plane_sha256']!=proof['final_plane_sha256'],
         'stock view controls did not distinguish actual pixel planes')
    variant={k:alternate[k] for k in ('final_plane_sha256','local_final_changed_pixels','private_png_sha256')}
    variant['rotation_degrees']=90
    variant['magnification']=altmag
    variant['pan_lattice']=[5,-5]
    if private_png is not None:
        with private_png.open('xb') as f: f.write(png)
    return dict(schema="mf9-original-or-author-shared-plane-v1",base=BASE,source=src,
                distinct_records_tested=len(mat),actual_native_surface=False,actual_atlas_frame=False,
                component_proof=proof,alternate_component_proof=variant,status="BLOCKER 001 / NO_GO")

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('repo','decoded','modules'):p.add_argument(n,type=Path)
    p.add_argument('--bnl',type=Path)
    p.add_argument('--held',type=Path)
    p.add_argument('--private-png',type=Path)
    p.add_argument('--held-area',choices=['pinned-cluster','pisochyn-core'],default='pinned-cluster')
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
