#!/usr/bin/env python3
"""Compile the held OMEGA017 map's FEA and actual diagnostic images."""
from __future__ import annotations
from argparse import ArgumentParser
from collections import defaultdict
from dataclasses import dataclass
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys
import zlib
from tempfile import TemporaryDirectory

from compose_017 import compose
from scene_read_017 import (BASE,TREE,NO_GO,KEYS,ROW,ORD,FEA_NAME,LINEAGE_NAME,PROOF_NAME,
    require,sha,encoded,record,plain,read_fea,edge_refs,exact_name,display_name,revision_ids,verify_lineage,xy)

HERE = Path(__file__).resolve().parent
ROLES = HERE.parent
TILES = TREE+"/omega_absolute_006/fea_tiles_mf6.py"
TILES_SHA = "26ee8d49c8481c05d7709e4eef723e62944071f02c6f34b729be26c9567b08aa"
FONT_MODULE = TREE+"/omega_absolute_016/atlas/fnt_bitmap_016.py"
FONT_MODULE_SHA = "4ba03f1d8dec6acdb3c5fca7981c3860e3ee5efa622e1e7facc2876f4b9a63bc"
FONT_SHA = "b34d0458dcc30cc9a130520969ba66a8de5f06e3d605b61540ebf3263328c77e"
PITCH = 256
DESC = struct.Struct(">19i")
_LINE_MASK = {1:7,2:3,3:7}


def load_exact(path, expected, tag):
    raw=plain(path)
    require(sha(raw)==expected,"pinned utility changed: "+path.name)
    spec=importlib.util.spec_from_file_location(tag,path)
    m=importlib.util.module_from_spec(spec)
    sys.modules[tag]=m
    exec(compile(raw,str(path),"exec"),vars(m))
    return m


def exact_repo(repo):
    require(subprocess.check_output(["git","--no-replace-objects","-C",str(repo),
                                     "rev-parse","HEAD"],text=True).strip()==BASE,
            "expected immutable OMEGA 016 checkout")


def utilities(repo):
    tiles=load_exact(repo/TILES,TILES_SHA,"_atlas17_frozen_tiles")
    _,writer=tiles.public_tools(repo)
    return tiles,writer


def road_roles(layout,resources):
    sys.path.insert(0,str(ROLES/"road"))
    sys.path.insert(0,str(ROLES/"resources"))
    try:
        from road_readback_017 import open_layout
        from pack_read_017 import read_pack
        road=open_layout(layout)
        pack=read_pack(layout,resources,road=road)
        return road,pack
    finally:
        del sys.path[:2]


def font_oracle(repo,font_blob):
    if font_blob is None:
        return {"mode":"author diagnostic 3x5 only"}, {}
    require(sha(font_blob)==FONT_SHA and len(font_blob)==6663,
            "require exact independently licensed 006 ROM-font bytes")
    font=load_exact(repo/FONT_MODULE,FONT_MODULE_SHA,"_atlas17_frozen_font")
    strike=font.fnt_bitmap(font_blob)
    proof=font.verify_freetype(font_blob,strike)
    require(proof["width_height_bearing_and_rows_equal"]==236, "pinned OEM font control extent")
    return {"mode":"local verified FNT bitmap, no native graphics selection","font_sha256":FONT_SHA,**proof}, {
        "glyphs":lambda s,p: font.glyph_points(strike,s,*p)[0]}


@dataclass(frozen=True)
class Atom:
    edge: str
    number: int | None
    level: int
    cell: int
    a: tuple[int,int]
    b: tuple[int,int]
    label: bytes
    rd: int
    street: str
    keys: tuple[int,...]

    def row(self):
        kind, mask = (195,4) if self.label else (190,_LINE_MASK[self.level])
        a,b=self.a,self.b
        head=ROW.pack(kind,7 if self.label else 2,1025,2,*a,mask)
        if self.label:
            return head+self.label+b"\0"+struct.pack(">4i",*a,*b)
        return head+b"\0"+struct.pack(">iihh",*a,b[0]-a[0],b[1]-a[1])

    def provenance(self, i):
        kind,mask=(195,4) if self.label else (190,_LINE_MASK[self.level])
        return {"edge":self.edge,"fragment":self.number,"rd":self.rd,"street_id":self.street,
                "physical_s5_keys":list(self.keys),
                "wire":[self.level,self.cell,i,kind,mask,list(self.a),list(self.b),self.label.decode("ascii")]}


def plan(road,pack,tiles, policy="full-name"):
    """Derive geometry only from independently reconstructed typed S5 owners."""
    ids=revision_ids(road,pack)
    edges=edge_refs(road["owners"])
    names=pack["street_names"]
    actual=pack["edges"]
    require(set(actual)=={k for _, ks in edges.values() for k in ks}, "missing address/road physical ownership")
    for edge,((typed,rd,name),keys) in edges.items():
        exact_name(names,rd)
        for k in keys:
            item=actual[k]
            require((item["edge"],item["rd"],item["street_id"])==(edge,rd,name),
                    "address pack refers to another named S5")
    all_points=[xy(p[:2]) for (t,_,_),_ in edges.values() for p in t]
    west,south=[min(v)//PITCH*PITCH for v in zip(*all_points)]
    nx,ny=[(max(v)-low)//PITCH+1 for low,v in zip((west,south),zip(*all_points))]
    require(nx*ny <= 2048,"scene exceeds local bounds")
    grid=tiles.Grid(west,south,PITCH,PITCH,nx,ny)
    atoms=defaultdict(list)
    labels=defaultdict(list)
    collapses=0
    for edge,((typed,rd,street),keys) in edges.items():
        ab=tuple(xy(p[:2]) for p in typed)
        pieces,collapsed=tiles.pieces(grid,ab)
        collapses+=collapsed
        for i,(cell,line) in enumerate(pieces):
            require(len(line)==2,"straight S5 clips must stay single-stroke")
            a,b=line
            for level in (1,2,3):
                atoms[level,cell].append(Atom(edge,i,level,cell,a,b,b"",rd,street,keys))
            if grid.anchor_owner(b)==cell:
                # Stable synthetic point selection; no proximity-based binding.
                labels[rd].append(((b[0]-a[0])**2+(b[1]-a[1])**2,edge,i,cell,a,b,street,keys))
    require(set(labels)==set(names) and all(labels.values()), "no reviewed stable label anchor per RD")
    for rd, choices in sorted(labels.items()):
        _,edge,i,cell,a,b,street,keys=sorted(choices,key=lambda row:(-row[0],row[1],row[2]))[0]
        atoms[3,cell].append(Atom(edge,None,3,cell,a,b,display_name(names,rd,policy),rd,street,keys))
    line_refs=[]
    for level_cell in sorted(atoms):
        ordered=sorted(atoms[level_cell],key=lambda a:(a.label!=b"",a.edge,a.number or 0,a.rd))
        atoms[level_cell]=ordered
        line_refs.extend(a.provenance(i) for i,a in enumerate(ordered))
    ident=dict(**ids,label_policy=policy,grid=[west,south,PITCH,PITCH,nx,ny],features=line_refs)
    return grid, atoms, ident, all_points, collapses


def serialize(grid, atoms, writer):
    out=bytearray(404)
    rawmax,storedmax=0,0
    for l,keys in enumerate(KEYS):
        DESC.pack_into(out,100+l*DESC.size,grid.x,grid.y,grid.X,grid.Y,grid.dx,grid.dy,grid.nx,grid.ny,
                       190 if l else 0,len(keys),*keys,*([0]*(8-len(keys))),len(out))
        cells=[]
        for c in range(grid.nx*grid.ny):
            z=atoms.get((l,c),())
            payload=b"".join(a.row() for a in z)
            cells.append(writer.Cell(payload,len(z)))
            rawmax=max(rawmax,len(payload))
        directory,payload=writer.emit_cells(cells,len(out)+(len(cells)+1)*ORD.size)
        off=tuple(struct.unpack_from(">I",directory,p)[0] for p in range(0,len(directory),ORD.size))
        storedmax=max(storedmax,max((b-a for a,b in zip(off,off[1:])),default=0))
        out+=directory+bytes(6)+payload
    struct.pack_into(">III",out,88,4,rawmax,storedmax)
    return bytes(out)


def compile_scene(repo,road,pack,*,font_blob=None, label_policy="full-name"):
    """Public library entry. Inputs from opened Road and Resource artifacts."""
    tiles,writer=utilities(repo)
    grid, atoms, identity, points, collapses=plan(road,pack,tiles,label_policy)
    fea=serialize(grid,atoms,writer)
    rows,g=read_fea(fea)
    require(g==identity["grid"],"decoded grid changed")
    counts=verify_lineage(rows,identity["features"],road["owners"],pack["street_names"],label_policy)
    identity["fea_sha256"]=sha(fea)
    out={FEA_NAME:fea,LINEAGE_NAME:encoded(identity)}
    font,args=font_oracle(repo,font_blob)
    ext=[tuple(v) for v in zip(*points)]
    center=tuple((min(v)+max(v))//2 for v in ext)
    span=max(max(v)-min(v) for v in ext)
    extent=max(256,span*3)
    rendered=[]
    view_policy=((50000,0,(0,0)),(100000,0,(0,0)),(200000,0,(0,0)),
                 (200000,1,(span//32,-span//48)),(200000,2,(0,0)),(500000,0,(0,0)))
    for scale,turn,pan in view_policy:
        pos=tuple(a+b for a,b in zip(center,pan,strict=True))
        pixels,proof=compose(rows,scale=scale,turn=turn,center=pos,extent=extent,**args)
        require((proof["text_pixels"]>0)==(scale==200000) and
                (proof["road_pixels"]>0)==(scale!=500000),"incorrect visible scale or camera")
        name=f"SCENE-{scale}-T{turn}.NON_DRIVABLE.png"
        out[name]=pixels
        rendered.append({"file":name,**proof})
    idx=next(k for k in rendered if k["scale"]==200000)
    require(len({r["sha256"] for r in rendered if r["scale"]==200000})==3,
            "pan/turn produced indistinguishable diagnostics")
    ids=revision_ids(road,pack)
    nocc=len(road["owners"])
    report={"schema":"omega017-held-fea-v1","release":NO_GO,**ids,
            "installable":False,"live_atlas":False,"native_font_selection":False,"gates_promoted":[],
            "physical_frame":False,"native_rendered_pixels":0,"display_scope":"independent host only",
            "files":{k:record(v) for k,v in sorted(out.items())},"grid":g,"label_policy":label_policy,
            "type190_fragments":sum(f.kind==190 for f in rows),"type195_titles":counts[1],
            "title_keys_at_200000":[r["text"] for r in idx["labels"]],
            "source_s5_occurrences":nocc,"source_logical_edges":counts[0]//3,
            "reciprocal_copy_collapse":nocc-counts[0]//3,
            "rounded_point_only_fragments":collapses,
            "wire_roundtrip_exact":True,"frame_proofs":rendered,"font":font}
    return report,out


def save(out, report, files):
    require(out.name.endswith(".NON_DRIVABLE") and out.parent.is_dir() and
            not out.exists() and not out.is_symlink(),"expected fresh disabled preview directory")
    with TemporaryDirectory(dir=out.parent,prefix=".scene017-") as tmp:
        p=Path(tmp)/"scene"
        p.mkdir(mode=0o700)
        for k,v in files.items():
            (p/k).write_bytes(v)
        (p/PROOF_NAME).write_bytes(encoded(report))
        require(not out.exists() and not out.is_symlink(),"will not overwrite output")
        p.rename(out)


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    for name in ("repo","road-layout","resource-pack","output"):
        p.add_argument("--"+name,required=True,type=Path)
    p.add_argument("--font",type=Path,help="optional private exact FNT control, not a release input")
    p.add_argument("--label-policy",choices=("full-name","reviewed-first-word"),default="full-name")
    a=p.parse_args(argv)
    try:
        exact_repo(a.repo)
        road,pack=road_roles(a.road_layout,a.resource_pack)
        report,files=compile_scene(a.repo,road,pack,font_blob=plain(a.font) if a.font else None,label_policy=a.label_policy)
        save(a.output,report,files)
        sys.stdout.buffer.write(encoded(report))
    except (OSError,ValueError,KeyError,TypeError,ImportError,struct.error,zlib.error) as e:
        p.exit(2,f"OMEGA 017 FEA HOLD: {e}\n")




if __name__=="__main__":
    main()
