"""Diagnostic host-font overlays anchored on decoded FEA lines / typed source settlement points."""
import argparse,hashlib,json,sqlite3,sys
from contextlib import closing
from pathlib import Path
import numpy as np
from PIL import ImageDraw
from wire_viewer_026 import WireScreen,ro,no
def run(base,g,wire,pin,idx,out,zoom=1.,angle=0.):
    screen=WireScreen(base,g,wire,pin,idx);screen.zoom=zoom;screen.angle=angle
    im=screen.frame();before=hashlib.sha256(screen.shapes.tobytes()).hexdigest();bgrgb=hashlib.sha256(im.tobytes()).hexdigest();d=ImageDraw.Draw(im)
    # Bind each name to the middle of an actually emitted segment, never shifting geographic lines.
    with closing(ro(g)) as db:
        names=dict(db.execute("select s.key,w.name from segments s join ways w on w.id=s.way_id where w.name is not null and w.name<>''"))
    candidates=[]
    for (category,n),rows in screen.names.items():
        if category=='settlement':
            for name,x,y in rows:candidates.append((0,n,x,y,name,category))
    import math
    L=math.cos(math.radians(screen.mid[1]/1e5));f=min(760/max(1,(screen.hi[0]-screen.lo[0])*L),340/max(1,screen.hi[1]-screen.lo[1]))*zoom
    a=math.radians(angle);M=np.array([[L*math.cos(a),L*math.sin(a)],[math.sin(a),-math.cos(a)]])*f
    with (Path(wire)/'bindings.jsonl').open() as stream:
        for raw,shape in zip(stream,screen.shapes,strict=True):
            k=json.loads(raw)[2];name=names.get(k)
            if name:
                xy=shape.mean(axis=0);candidates.append((1,k,float(xy[0]),float(xy[1]),name,'street'))
    # Stable order; reserve title and footer; do not emit a replacement glyph.
    candidates.sort();boxes=[];used=set();counts={'street':0,'settlement':0};anchors=hashlib.sha256()
    for _,ident,x,y,name,category in candidates:
        if (category,name) in used or len(name)>80 or any(ord(ch) not in screen.cmap for ch in name):continue
        u,v=map(int,np.rint((np.array([x,y])-screen.mid)@M+[400,226]))
        rect=d.textbbox((u+3,v+1),name,font=screen.font,stroke_width=1)
        if rect[0]<4 or rect[1]<30 or rect[2]>=796 or rect[3]>=409:continue
        if any(not(rect[0]>b[2]+2 or rect[2]<b[0]-2 or rect[1]>b[3]+2 or rect[3]<b[1]-2) for b in boxes):continue
        used.add((category,name));boxes.append(rect);counts[category]+=1
        color='#f5b769' if category=='settlement' else '#dde8f1'
        d.text((u+3,v+1),name,font=screen.font,fill=color,stroke_width=1,stroke_fill='#101621')
        anchors.update((json.dumps([category,ident,name,x,y,u,v],ensure_ascii=False)+'\n').encode())
        if len(boxes)==200:break
    after=hashlib.sha256(screen.shapes.tobytes()).hexdigest()
    no(before==after,'geometry displacement');im.save(out)
    return dict(schema='omega026-host-diagnostic-labels/1',geometry_pin=pin,geo_frame_sha256=bgrgb,shape_bytes_sha256=after,labeled_frame_sha256=hashlib.sha256(im.tobytes()).hexdigest(),png_sha256=hashlib.sha256(Path(out).read_bytes()).hexdigest(),labels=counts,anchors_sha256=anchors.hexdigest(),camera=[zoom,angle],wire_equal_after_labels=True,anchor='street: midpoint of physically decoded stroke named via binding; settlement: typed source place-node; text shifted by 3/1 display pixels only',native_fea_labels=False,native_atlas=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('base','geometry','wire','geometry_sha','source_index','out'):p.add_argument(k)
    p.add_argument('--zoom',type=float,default=1.);p.add_argument('--angle',type=float,default=0.);a=p.parse_args();print(json.dumps(run(a.base,a.geometry,a.wire,a.geometry_sha,a.source_index,a.out,a.zoom,a.angle),sort_keys=True))
