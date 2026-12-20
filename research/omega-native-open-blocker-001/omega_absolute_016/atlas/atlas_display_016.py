"""Pin exact earlier inputs, materialize a detached layer and local font diagnostics.

No OEM graphical context is constructed or called through a fake provider.
All original data and RGB565/FEA output remain private.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import zlib

from fnt_bitmap_016 import require, sha, fnt_bitmap, verify_freetype, paint

BASE="1d0c3bd4f7d58ca0e9b35afd0eaf8d378a296880"
TREE=Path("research/omega-native-open-blocker-001")
STATUS="BLOCKER 001 / NO_GO"
GRAPH="d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
COARSE="1ab82d18d586d1b2a2cf87ff992d140a4d7b6d6050371fbdde816a3da8504106"
COARSE_RECEIPT="194c37c12b07846043e9b891a01e64aba12ed5ced1b0a9214e8a1fc7d2df83d0"
IMG="ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
FONT="b34d0458dcc30cc9a130520969ba66a8de5f06e3d605b61540ebf3263328c77e"
FONT_HEAD="4218763263bba92a61700b55546c581e7e7fd1286cb89245cf75505181a49553"
ISO="0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
ORIG_FEA="dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b"
TILE=struct.Struct(">IIH")
PLACES=(("kharkiv",(3623000,4999000),1280,b"KH"),("pisochyn",(3610000,4996000),1600,b"PIS"))
PRIVATE_FEA="GRAPH-DISPLAY-200K-TEXT.NON_DRIVABLE.fealab"
FONTCOLOR=0xFFFF


def rec(b):
    return dict(bytes=len(b),sha256=sha(b))


def encode(x):
    return (json.dumps(x,indent=2,sort_keys=True,ensure_ascii=True,allow_nan=False)+"\n").encode()


def pin(path, expected, cap):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= cap,
            f"unsupported input file: {path.name}")
    raw=path.read_bytes()
    require(sha(raw)==expected,f"exact hash required: {path.name}")
    return raw


def source_font(decoded):
    rom=pin(decoded/"addressed_image.bin",IMG,20_000_000)
    base,off=0x8c1f0000,0x8d1fBCD8-0x8c1f0000
    hdr,=struct.unpack_from("<I",rom,0x44)
    require(rom[0x40:0x44]==b"ECEC" and hdr==0x8d2f66cc,"no pinned ROM catalogue")
    modules,=struct.unpack_from("<I",rom,hdr-base+0x10)
    files,=struct.unpack_from("<I",rom,hdr-base+0x30)
    writable,_,_,size,room,name,store=struct.unpack_from("<7I",rom,hdr-base+84+32*modules+28*4)
    require((modules,files,writable,size,room,store)==(154,619,7,6663,6663,base+off) and
            rom[name-base:name-base+13]==b"LK841_17.fnt\0","wrong exact ordinary ROM font record")
    font=rom[off:off+size]
    require(sha(font)==FONT and sha(font[:64])==FONT_HEAD,"font differs from independent 006 ROM reference")
    return font


def label_record(text, points, mask=4):
    require(type(text) is bytes and 1 <= len(text) <= 6 and
            all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789-" for c in text) and
            len(points)==2 and all(len(p)==2 for p in points) and mask in (1,2,4,8),
            "bounded new independent test label")
    return struct.pack(">BBHiiiB",195,7,1025,2,*points[0],mask)+text+b"\0"+struct.pack(">4i",*points[0],*points[1])


def hidden_counts(m3,vm,sec,row):
    r=m3.mask_slots(vm,row,sec)
    bits=r["slot_bits"]
    accepted=r["tested_all_profile_slots"]
    require(bits[10:13]==[2,4,8] and accepted[10:13]==[False,True,False],"expected exact slot 11 visibility only")
    return accepted[10:13]


def frame_source(coarse_dir):
    require(coarse_dir.is_dir() and not coarse_dir.is_symlink() and coarse_dir.name.endswith(".NON_DRIVABLE"),
            "require private fresh 012 coarse output")
    names={"H26-COARSE-FEA-012.json","GEO-BASIS.NON_DRIVABLE.mp0lab","GRAPH-DISPLAY-200K.NON_DRIVABLE.fealab"}
    require({p.name for p in coarse_dir.iterdir()}==names,"coarse pair exact members required")
    doc=json.loads(pin(coarse_dir/"H26-COARSE-FEA-012.json",COARSE_RECEIPT,100_000))
    mp0=pin(coarse_dir/"GEO-BASIS.NON_DRIVABLE.mp0lab",GRAPH,2_000_000)
    f=pin(coarse_dir/"GRAPH-DISPLAY-200K.NON_DRIVABLE.fealab",COARSE,300_000)
    require(doc["artifacts"]["GEO-BASIS.NON_DRIVABLE.mp0lab"]==rec(mp0) and
            doc["artifacts"]["GRAPH-DISPLAY-200K.NON_DRIVABLE.fealab"]==rec(f) and
            f[:88]==bytes(88) and mp0[48:64]==bytes(16),"bound disabled format only")
    return mp0,f


def joined_label_view(l15, f5, view, viewport, width, height):
    setup, proj = viewport
    def mapped(vm):
        setup(vm)
        vm.put(f5.V+0x1c,struct.pack("<I",l15.CLIP))
        vm.put(l15.CLIP,struct.pack("<4i",0,0,height,width))
    return mapped,proj


def stock_request(l15,f5,tl,vm,row,view,width,height):
    # O15 paths run unchanged. The numerical clipping oracle now uses the
    # same width and height as the physical detached plane.
    bit=row[16]
    hdr,n,_=f5.stop_before_allocation(vm,row,bit)
    obj, txt, _ = tl.label(vm,row,bit)
    dec,_=l15.decoded_geometry(vm,f5,hdr,row[n:])
    obj, _ = l15.projection(vm,f5,hdr,obj,dec,view)
    p,q=tuple(struct.iter_unpack("<2i",dec))
    want=l15.label_oracle(txt,view[1](p),view[1](q),hdr[2],clip=(0,0,height,width))
    packet,_=l15.dispatch(vm,f5,obj,view,intake=want is not None)
    require(packet==want,"OEM request and standalone geometric oracle disagree")
    return packet, (l15.intake_prefix(vm,f5,packet) if packet else None)


def selected_blob(blob, env, atlas):
    def read(off,n,label):
        require(n>0 and 0<=off<=len(blob)-n,"private ordinary FEA extent")
        raw=blob[off:off+n]
        return raw,dict(offset=off,bytes=n,sha256=sha(raw),explicit_host_read=True)
    return atlas.CellReader(blob[:404],len(blob),read,env["directory"],None,env["raw_cell"])


def verify_appends(before,after,addition,coarse,reader):
    g,s,prior=coarse.tile_rows(before)
    G,S,posterior=coarse.tile_rows(after)
    require(g==G and s==S and before[:92]==after[:92] and before[100:s]==after[100:s],
            "text extension changed L0–L2 or undid disabled header")
    recovered={}
    for i,((a,z,n,c),(u,v,m,k)) in enumerate(zip(prior,posterior,strict=True)):
        raw_before=reader._payload(before[a:z],n) if c else b""
        raw_after=reader._payload(after[u:v],m) if k else b""
        expected=addition.get(i,())
        require(k-c==len(expected) and raw_after[:len(raw_before)]==raw_before and
                raw_after[len(raw_before):]==b"".join(expected),"unexpected modified FEA content")
        if expected:
            recovered[i]=raw_after[len(raw_before):]
    return recovered


def png(plane,width,height,pitch):
    """Portable unfiltered PNG; no stock splash image or screenshot."""
    def chunk(name,b):
        return struct.pack(">I",len(b))+name+b+struct.pack(">I",zlib.crc32(name+b))
    scan=bytearray()
    for y in range(height):
        scan.append(0)
        for (rgb,) in struct.iter_unpack("<H",plane[y*pitch:y*pitch+2*width]):
            scan.extend(((rgb>>11)*255//31,((rgb>>5)&63)*255//63,(rgb&31)*255//31))
    return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">II5B",width,height,8,2,0,0,0))+
            chunk(b"IDAT",zlib.compress(scan,9))+chunk(b"IEND",b""))


def experiment(a):
    require(subprocess.check_output(("git","--no-replace-objects","-C",str(a.repo),"rev-parse","HEAD"),
            text=True).strip()==BASE,"exact OMEGA 015 checkout required")
    stage=a.repo/TREE
    pin(stage/"omega_absolute_015/atlas/atlas_l15.py",
        "b20a6197062e600db13720ec8571b4f3d535edb651c97a05192a53d7174593e2",100_000)
    pin(stage/"omega_absolute_012/atlas/coarse_fea_012.py",
        "631833f8fbaf2500791588645cc2b09506765cb4d426dca1160c567da84ceb17",100_000)
    sys.path[:0]=[str(stage/"omega_absolute_015/atlas"),str(stage/"omega_absolute_012/atlas")]
    import atlas_l15 as l15
    import coarse_fea_012 as coarse
    font_bytes=source_font(a.decoded)
    font=fnt_bitmap(font_bytes)
    font_check=verify_freetype(font_bytes,font)
    require((font.height,font.ascent,len(font.entries),font_check["width_height_bearing_and_rows_equal"])
            ==(17,14,240,236),"unexpected exact bitmap face catalog")
    f5,tl,vm,controls=l15.load_inputs(a.repo_014,a.modules,a.original)
    outputs={}
    original_rows=[]
    for level,cell,ord,wire,desc in controls:
        pt=struct.unpack_from(">2i",wire,len(wire)-8)
        for turn in (0,1):
            view=l15.viewport((pt[0]+32,pt[1]-16),512,turn,f5)
            p,proof,_=l15.source_packet(vm,f5,tl,wire,view)
            require(p is not None and proof["native_queue_intake"]["text_intake_prefix"],
                    "missing established original text coordinates")
            px,account=paint(font,p[-1],p[:2],bytes(l15.W*l15.H*2),l15.W,l15.H,l15.W*2,FONTCOLOR)
            require(account["painted_delta_pixels"]>0 and account["clipped_mask_bits"]==0,
                    "expected visible original glyph preview")
            name=f"original-L{level}-{cell}-{ord}-turn{turn*90}.png"
            image=png(px,l15.W,l15.H,l15.W*2)
            outputs[name]=image
            original_rows.append(dict(level=level,cell=cell,ordinal=ord,turn_degrees=turn*90,
                     native_anchor=list(p[:2]),text_sha256=sha(p[-1]),wire_sha256=sha(wire),
                     image=name,image_sha256=sha(image),**account))
    landmarks=[]
    statuses={}
    if a.coarse:
        # Actual H26 1:200k FEA and MP0 from new 012 replay, no copied OEM metadata.
        mp0,pre=frame_source(a.coarse)
        r,st,lod,reader,tiles,road,rect,atlas=coarse.exact_repo(a.repo_011)
        _,writer=tiles.public_tools(r)
        grid,_,_=coarse.tile_rows(pre)
        x0,y0,dx,dy,nx,ny=grid
        addition=defaultdict(list)
        for name,coord,e,text in PLACES:
            # Deliberately synthetic text at an explicit diagnostic control point,
            # not address validation or an OEM labeling policy.
            x,y=coord
            pt=(x+16,y+12)
            ix,iy=(x-x0)//dx,(y-y0)//dy
            require(0<=ix<nx and 0<=iy<ny and ((pt[0]-x0)//dx,(pt[1]-y0)//dy)==(ix,iy),
                    "new label must remain inside its exact numeric tile")
            cell=iy*nx+ix
            wire=label_record(text,(coord,pt))
            addition[cell].append(wire)
            landmarks.append((name,coord,e,cell,wire,pt))
        new=coarse.write_extension(pre,addition,reader,writer)
        got=verify_appends(pre,new,addition,coarse,reader)
        require(sum(len(v) for v in addition.values())==2 and got,"missing detached labels")
        env=atlas.runtime(st,r,a.decoded,a.modules)
        s=env["shared"]
        raws=(selected_blob(pre,env,atlas),selected_blob(new,env,atlas))
        require(env["choose"](pre[:404])==env["choose"](new[:404]),"numeric scale keys changed")
        rows=[]
        for name,coord,e,cell,wire,pt in landmarks:
            seen=hidden_counts(env["m3"],env["vm"],env["textsec"],wire)
            for slot,turn,pan in ((10,0,(0,0)),(11,0,(0,0)),(11,1,(28,-20)),(12,0,(0,0))):
                center=tuple(a+b for a,b in zip(coord,pan,strict=True))
                v=atlas.View(name,slot,center,e,turn)
                # The exact original renderer's host capture target is passed
                # unchanged. Compare roads before/after new true FEA rows.
                a0,p0=atlas.render_scene(env,raws[0],v,3)
                a1,p1=atlas.render_scene(env,raws[1],v,3)
                view=joined_label_view(l15,f5,v,v.component_args(s,env["f8"],env["base"]),s.W,s.H)
                require(p0==p1,"diagnostic text changed numeric road raster")
                path=None
                if slot==11:
                    require(cell in a1["cell_ordinals"] and p0!=s.background(),"expected road contrast at 1:200000")
                    q,i=stock_request(l15,f5,tl,vm,wire,view,s.W,s.H)
                    require(q and q[:2]==view[1](pt) and i["text_intake_prefix"],
                            "stock authored second-point text input did not reproduce")
                    combined,pixels=paint(font,q[-1],q[:2],p1,s.W,s.H,s.PITCH,FONTCOLOR)
                    require(pixels["painted_delta_pixels"]>0,"new glyph did not alter the actual preview")
                    path=f"{name}-200000-turn{turn*90}.png"
                    outputs[path]=png(combined,s.W,s.H,s.PITCH)
                else:
                    pixels={"painted_delta_pixels":0}
                rows.append(dict(city=name,slot=slot,slot_bit=v.bit,scale=a1["nominal_scale_key"],
                     turn_degrees=turn*90,native_mask_slots_10_to_12=seen,
                     text_processed=slot==11,wire_sha256=sha(wire),exact_road_plane_sha256=sha(p1),
                     road_raster_pixels=a1["lab_plane_changed_pixels"],diagnostic_image=path,
                     camera_center=list(center),**pixels))
        outputs[PRIVATE_FEA]=new
        statuses=dict(graph_mp0_sha256=sha(mp0),coarse_fea_sha256=sha(pre),labeled_fea_sha256=sha(new),
                      release_metadata_still_disabled=True,old_l3_rows_and_lower_levels_unchanged=True,
                      authored_type195_rows=2,graph_byte_changes=0,views=rows)
    require(outputs and all(p not in (".","..") and "/" not in p for p in outputs),"unsafe artifact name")
    report=dict(schema="omega016-local-fnt-label-layer-v1",release=STATUS,base_commit=BASE,
          original_iso_sha256=ISO,original_fea_sha256=ORIG_FEA,font_sha256=FONT,rom_reader="offline exact bytes",
          font_check=font_check,original_panels=original_rows,author_h26=statuses,
          compositor="new host diagnostic RGB565; native label arguments only, no OEM font selection evidence",
          native_glyph_pixels=0,live_data_manager=False,live_graphics_provider=False,live_atlas=False,
          actual_CID_frame=False,media_created=False,gates_promoted=[],
          private_output={n:rec(b) for n,b in sorted(outputs.items())})
    return report,outputs


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("repo","repo-014","decoded","modules","original","output"):
        p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--repo-011",type=Path)
    p.add_argument("--coarse",type=Path)
    a=p.parse_args(argv)
    try:
        require(bool(a.coarse)==bool(a.repo_011),"author input and exact 011 checkout are jointly required")
        require(a.output.name.endswith(".NON_DRIVABLE") and a.output.parent.is_dir()
                and not os.path.lexists(a.output),"expected fresh private .NON_DRIVABLE output path")
        report,out=experiment(a)
        a.output.mkdir(mode=0o700)
        for n,b in out.items():
            (a.output/n).write_bytes(b)
        sys.stdout.buffer.write(encode(report))
        return 0
    except (OSError,ValueError,RuntimeError,TypeError,KeyError,struct.error,subprocess.SubprocessError) as e:
        p.exit(2,f"OMEGA 016 ATLAS HOLD: {e}\n")


if __name__=="__main__":
    raise SystemExit(main())
