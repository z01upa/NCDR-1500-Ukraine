"""Offline civilian diagnostic viewer for the O25 neutral geometry SQLite contract."""
from __future__ import annotations
import argparse, hashlib, json, math, os, sqlite3, tempfile
from collections import Counter
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont, PngImagePlugin, features, __version__ as pillow_version

BANNER = 'LAB / NON_DRIVABLE'
FOOTER = 'Geometry only | Not Siemens Atlas | (C) OpenStreetMap contributors, ODbL'
DEFAULT_FONT = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'

def digest(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(256*1024),b''): h.update(b)
    return h.hexdigest()

def clip(x,y,X,Y,left,top,right,bottom):
    """Liang-Barsky segment clipping, including a segment spanning the whole viewport."""
    lo,hi=0.,1.
    for p,q in ((x-X,x-left),(X-x,right-x),(y-Y,y-top),(Y-y,bottom-y)):
        if p==0:
            if q<0:return
            continue
        t=q/p
        if p<0:lo=max(t,lo)
        else:hi=min(t,hi)
        if lo>hi:return
    return [(round(x+t*(X-x)),round(y+t*(Y-y))) for t in (lo,hi)]

RENDER_SQL = "SELECT s.key,s.way_id,s.ax,s.ay,s.bx,s.by,w.name FROM segments s LEFT JOIN ways w ON w.id=s.way_id ORDER BY s.key"
def wire(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
def camera_digest(r):return hashlib.sha256(wire({k:r[k] for k in ('width','height','zoom','angle','pan','center_lonlat','labels_enabled','font_sha256','pillow','freetype','renderer_sha256','projection_sha256')})).hexdigest()
def checked_meta(db):
    m=dict(db.execute('SELECT k,v FROM meta'))
    if m.get('schema')!='omega025-neutral/v1' or m.get('disposition')!='LAB_NON_DRIVABLE_NOT_MP0' or not all(k in m for k in ('profile','source_sha256','geometry_sha256')):raise ValueError('not a neutral lab geometry')
    return m
def png_meta(m):
    meta=PngImagePlugin.PngInfo()
    for key,value in sorted({'Usage':BANNER,'Source SHA256':m['source_sha256'],'Geometry SHA256':m['geometry_sha256'],'Attribution':'© OpenStreetMap contributors; https://www.openstreetmap.org/copyright','Renderer':'O25 neutral logical geometry, not FEA or Atlas'}.items()):meta.add_text(key,value)
    return meta

def render(db_path,out_png,*,width=960,height=640,zoom=1.,angle=0.,center=None,pan=(0,0),font=None,labels=False):
    """Draw *logical* segments once. No routability overlay. Use an independent output path."""
    db_path=Path(db_path); out_png=Path(out_png)
    if out_png.suffix.lower()!='.png' or out_png.resolve()==db_path.resolve(): raise ValueError('separate .png output required')
    if not (384<=width<=4096 and 160<=height<=4096) or not (0.01<=zoom<=5000): raise ValueError('viewport or zoom outside contract')
    if len(pan)!=2 or not all(math.isfinite(v) for v in (*pan,angle)):raise ValueError('invalid pan or angle')
    face=Path(font or DEFAULT_FONT)
    ft=ImageFont.truetype(str(face),12,layout_engine=ImageFont.Layout.BASIC)
    legend=ImageFont.truetype(str(face),14,layout_engine=ImageFont.Layout.BASIC)
    valid_chars=None
    if labels:
        from fontTools.ttLib import TTFont
        with TTFont(face) as tt:valid_chars=set(tt.getBestCmap())
    counts=Counter()
    db=sqlite3.connect(db_path.resolve().as_uri()+'?mode=ro',uri=True)
    try:
        db.execute('PRAGMA trusted_schema=OFF'); db.execute('BEGIN')
        m=checked_meta(db)
        n,x0,y0,x1,y1=db.execute('SELECT count(*),min(min(ax,bx)),min(min(ay,by)),max(max(ax,bx)),max(max(ay,by)) FROM segments').fetchone()
        if not n:raise ValueError('empty geometry')
        if center is not None and (len(center)!=2 or not (-180<=center[0]<=180 and -85<=center[1]<=85)):raise ValueError('bad center lon/lat')
        cx,cy=(center[0]*1e7,center[1]*1e7) if center else ((x0+x1)/2,(y0+y1)/2)
        lonfactor=math.cos(math.radians((y0+y1)/2e7))
        if lonfactor<=0:raise ValueError('pole outside local projection')
        w,h=width,height; top,bot=30,h-21
        s=min((w-28)/max(1,(x1-x0)*lonfactor),(bot-top-28)/max(1,y1-y0))*zoom
        C=math.cos(math.radians(angle));S=math.sin(math.radians(angle))
        def pt(x,y):
            dx=(x-cx)*lonfactor*s;dy=(cy-y)*s
            return (w/2+pan[0]+C*dx-S*dy,(top+bot)/2+pan[1]+S*dx+C*dy)
        im=Image.new('RGB',(w,h),(17,28,40));d=ImageDraw.Draw(im)
        anchors=[];seen=set()
        # ORDER BY fixes both draw order and label tie-break independent of physical layout.
        projection=hashlib.sha256()
        for k,wid,ax,ay,bx,by,name in db.execute(RENDER_SQL):
            projection.update(wire((k,wid,ax,ay,bx,by,name)))
            edge=clip(*pt(ax,ay),*pt(bx,by),0,top,w-1,bot-1)
            if edge is None:continue
            a,b=edge
            d.line((a,b),fill=(113,184,207) if name else (75,111,133),width=1)
            counts['segments_drawn']+=1
            if labels and name and wid not in seen and len(anchors)<200:
                if len(name)>100 or any(ord(c) not in valid_chars for c in name):
                    counts['unsupported_or_overlong_label_segments']+=1;continue
                mid=((a[0]+b[0])//2,(a[1]+b[1])//2)
                box=d.textbbox(mid,name,font=ft,stroke_width=1)
                if not (3<=box[0]<box[2]<w-3 and top+2<=box[1]<box[3]<bot-2):continue
                if any(not (box[0]>z[2]+6 or z[0]>box[2]+6 or box[1]>z[3]+3 or z[1]>box[3]+3) for z,_,_ in anchors):continue
                anchors.append((box,mid,name));seen.add(wid)
        for _,pos,txt in anchors:d.text(pos,txt,font=ft,fill='#fff4ca',stroke_width=1,stroke_fill='#16232d')
        d.rectangle((0,0,w-1,top-1),fill='#772829');d.text((8,5),BANNER,font=legend,fill='white')
        d.rectangle((0,bot,w-1,h-1),fill='#16232d')
        footer=FOOTER if w>=540 else '(C) OpenStreetMap contributors, ODbL | Not Atlas'
        d.text((6,bot+2),footer,font=ft,fill='white')
        meta=png_meta(m)
        with tempfile.NamedTemporaryFile(dir=out_png.parent,suffix='.png',delete=False) as tmp:tempname=tmp.name
        try:
            im.save(tempname,format='PNG',pnginfo=meta,compress_level=9)
            with Image.open(tempname) as reread:
                reread.load()
                if reread.size!=im.size or reread.info.get('Usage')!=BANNER or reread.tobytes()!=im.tobytes(): raise ValueError('PNG readback failed')
            os.replace(tempname,out_png)
        finally:Path(tempname).unlink(missing_ok=True)
        r=dict(schema='omega025/diagnostic-frame/1',profile=m['profile'],source_sha256=m['source_sha256'],geometry_sha256=m['geometry_sha256'],width=w,height=h,segments=n,segments_drawn=counts['segments_drawn'],labels_drawn=len(anchors),unsupported_or_overlong_label_segments=counts['unsupported_or_overlong_label_segments'],font_sha256=digest(face),pillow=pillow_version,png_sha256=digest(out_png),rgb_sha256=hashlib.sha256(im.tobytes()).hexdigest(),zoom=zoom,angle=angle,pan=list(pan),center_lonlat=center,native_atlas=False,road_permissions_granted=0,release='BLOCKER 001 / NO_GO')
        r.update(labels_enabled=labels,renderer_sha256=digest(__file__),freetype=features.version('freetype2'),projection_sha256=projection.hexdigest());r['camera_seal']=camera_digest(r);return r
    finally:db.close()

def rebind_frame(old_png,old_report,geometry_path,out_png):
    """Skip rasterization only for a trusted cached receipt + identical logical projection."""
    r=dict(old_report) if isinstance(old_report,dict) else json.loads(Path(old_report).read_text(encoding='utf8'))
    old=Path(old_png);out=Path(out_png);gp=Path(geometry_path)
    if out.suffix.lower()!='.png' or out.resolve() in (old.resolve(),gp.resolve()):raise ValueError('separate output required')
    if (r['renderer_sha256']!=digest(__file__) or r['camera_seal']!=camera_digest(r) or r['pillow']!=pillow_version or r['freetype']!=features.version('freetype2') or digest(old)!=r['png_sha256']):raise ValueError('old frame or renderer/camera mismatch')
    db=sqlite3.connect(gp.resolve().as_uri()+'?mode=ro',uri=True)
    try:
        db.execute('PRAGMA trusted_schema=OFF');db.execute('BEGIN');m=checked_meta(db);proj=hashlib.sha256();cnt=0
        for row in db.execute(RENDER_SQL):proj.update(wire(row));cnt+=1
        if cnt!=r['segments'] or proj.hexdigest()!=r['projection_sha256']:raise ValueError('geometry or label projection changed: redraw required')
    finally:db.close()
    with Image.open(old) as im:
        if (im.mode!='RGB' or im.size!=(r['width'],r['height']) or im.info.get('Usage')!=BANNER or im.info.get('Source SHA256')!=r['source_sha256'] or im.info.get('Geometry SHA256')!=r['geometry_sha256'] or hashlib.sha256(im.tobytes()).hexdigest()!=r['rgb_sha256']):raise ValueError('old pixel/provenance mismatch')
        with tempfile.NamedTemporaryFile(dir=out.parent,suffix='.png',delete=False) as tmp:tempname=tmp.name
        try:
            im.save(tempname,format='PNG',pnginfo=png_meta(m),compress_level=9)
            with Image.open(tempname) as fresh:
                if fresh.tobytes()!=im.tobytes():raise ValueError('rebound pixels differ')
            os.replace(tempname,out)
        finally:Path(tempname).unlink(missing_ok=True)
    r.update(source_sha256=m['source_sha256'],profile=m['profile'],geometry_sha256=m['geometry_sha256'],png_sha256=digest(out));return r

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=['render']);p.add_argument('database');p.add_argument('output')
    p.add_argument('--width',type=int,default=960);p.add_argument('--height',type=int,default=640);p.add_argument('--zoom',type=float,default=1.);p.add_argument('--angle',type=float,default=0.);p.add_argument('--pan',type=float,nargs=2,default=(0,0));p.add_argument('--center',type=float,nargs=2);p.add_argument('--labels',action='store_true');p.add_argument('--font');p.add_argument('--report')
    args=vars(p.parse_args());args.pop('command');db=args.pop('database');out=args.pop('output');report=args.pop('report')
    if report and Path(report).resolve() in {Path(db).resolve(),Path(out).resolve()}:p.error('report must not overwrite input or PNG')
    res=json.dumps(render(db,out,**args),sort_keys=True,ensure_ascii=False)
    if report:Path(report).write_text(res+'\n',encoding='utf8')
    print(res)
if __name__=='__main__':main()
