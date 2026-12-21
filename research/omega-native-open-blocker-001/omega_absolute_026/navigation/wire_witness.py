"""Compare selected O26 strokes with frozen H26 authored FEA L0 cells; no broad census."""
from __future__ import annotations
import argparse, hashlib, json, struct, zipfile,zlib
from collections import Counter
from pathlib import Path
from road_strokes import require, encode, sha
from read_strokes import cells,unpack
FEAPIN='941b99c321d788caa78709790bb93cd1deef668b7cf322aec6d77648d072940d'
MEMBER='H26-METRIC.NON_DRIVABLE/disabled/DUAL.NON_DRIVABLE.fealab'
def evidence(out,archive):
    out=Path(out);m=json.loads((out/'manifest.json').read_text());require(m['way_id'] is not None,'select one small way')
    p=out/'TYPE20.NON_DRIVABLE.labparts';require(sha(p)==m['files'][p.name],'wrong selected wire')
    shapes=Counter(s for _,_,s in cells(p,m)); require(0<shapes.total()<=4096,'bounded targeted witness only')
    with zipfile.ZipFile(archive) as z:
        require(sum(x.filename==MEMBER for x in z.infolist())==1 and z.getinfo(MEMBER).file_size==1750731,'missing strict held FEA')
        b=z.read(MEMBER)
    require(hashlib.sha256(b).hexdigest()==FEAPIN,'strict H26 FEA pin')
    x,y,X,Y,dx,dy,nx,ny,*rest=struct.unpack_from('>19i',b,100);off=rest[-1]
    needed=set()
    for s in shapes:
        for px,py in (s[:2],s[2:]):
            if x<=px<=X and y<=py<=Y:needed.add((py-y)//dy*nx+(px-x)//dx)
    exact=Counter();opposite=Counter();same_wire=set();src_records=0
    for c in sorted(needed):
        a,n,k=struct.unpack_from('>IIH',b,off+c*10);e,=struct.unpack_from('>I',b,off+(c+1)*10)
        require(0<=a<=e<=len(b) and n==30*k,'known H26 row contract')
        cell=b[a:e] if n==e-a else zlib.decompress(b[a:e])
        require(len(cell)==n,'known H26 length');src_records+=k
        for j in range(k):
            raw=cell[j*30:j*30+30];s=unpack(raw);back=s[2:]+s[:2]
            if s in shapes:
                exact[s]+=1;require(encode(*s)==raw,'wire encoding mismatch');same_wire.add(s)
            if back in shapes:opposite[back]+=1
    return dict(known_h26_fea_sha256=FEAPIN,o26_wire_sha256=m['files'][p.name],way_id=m['way_id'],
                current_records=shapes.total(),known_l0_cells_reopened=len(needed),historical_records_in_examined_cells=src_records,
                exact_source_oriented_30byte_matches=sum(min(n,exact[s]) for s,n in shapes.items()),
                shapes_with_only_reverse_historical_witness=sum(n for s,n in shapes.items() if opposite[s] and not exact[s]),
                shapes_without_witness_in_either_direction=sum(n for s,n in shapes.items() if not (opposite[s] or exact[s])),
                historical_identity='XY and grammar only, not proof of the source way ID, road permissions, or physical OEM acceptance')
def render(out,file):
    from PIL import Image,ImageDraw
    out=Path(out);file=Path(file);m=json.loads((out/'manifest.json').read_text())
    require(not file.exists() and file.suffix.lower()=='.png' and m['way_id'] is not None,'new single-way diagnostic PNG only')
    p=out/'TYPE20.NON_DRIVABLE.labparts'; require(sha(p)==m['files'][p.name] and 1<=m['wire_records']<=4096,'wire size/pin')
    shapes=[row[2] for row in cells(p,m)];xs=[coord for s in shapes for coord in [s[0],s[2]]];ys=[coord for s in shapes for coord in [s[1],s[3]]]
    lx,rx=min(xs),max(xs);ly,ry=min(ys),max(ys)
    scale=min(598/max(1,rx-lx),248/max(1,ry-ly))
    def xy(x,y):return (round(320+(x-(lx+rx)/2)*scale),round(190-(y-(ly+ry)/2)*scale))
    im=Image.new('RGB',(640,350),(23,32,40));d=ImageDraw.Draw(im)
    d.text((14,14),'FEA TYPE 20  |  LAB / NON_DRIVABLE',fill=(255,240,164))
    for x,y,u,v in shapes:d.line([xy(x,y),xy(u,v)],fill=(93,210,225),width=2)
    d.text((14,325),'PHYSICAL CELL READBACK   /   DIAGNOSTIC ONLY   /   NOT SIEMENS ATLAS',fill=(190,201,210))
    with file.open('xb') as f:im.save(f,format='PNG')
    with Image.open(file) as rr: require(rr.convert('RGB').tobytes()==im.tobytes(),'PNG reread failed')
    return dict(png_sha256=sha(file),px=list(im.size),segments_rendered=len(shapes),source='physical cell bytes only; not raw input geometry',native_atlas=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['compare-h26','render']);p.add_argument('output');p.add_argument('other');a=p.parse_args();print(json.dumps((render if a.action=='render' else evidence)(a.output,a.other),sort_keys=True))
