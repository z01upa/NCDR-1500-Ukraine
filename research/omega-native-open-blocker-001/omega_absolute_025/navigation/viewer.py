"""Offline interactive viewer. No HTTP server, no direction finding, no target generation."""
import argparse, importlib.util, json, math, sqlite3, tempfile
from pathlib import Path
try:from .diagnostic import render,checked_meta,DEFAULT_FONT
except ImportError:from diagnostic import render,checked_meta,DEFAULT_FONT

def context(geometry):
    from contextlib import closing
    with closing(sqlite3.connect(Path(geometry).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN');m=checked_meta(db)
        return dict(profile=m['profile'],source_sha256=m['source_sha256'],geometry_sha256=m['geometry_sha256'],segments=db.execute('SELECT count(*) FROM segments').fetchone()[0],restrict_relations=db.execute('SELECT count(*) FROM restrictions').fetchone()[0],member_states=dict(db.execute('SELECT state,count(*) FROM members GROUP BY state')),issues=dict(db.execute('SELECT reason,count(*) FROM issues GROUP BY reason')),scope=m.get('role_scope','UNKNOWN'),road_permissions=0,mp0=False,atlas=False)
def civic(geometry,addresses,**kwargs):
    geom=context(geometry);path=Path(__file__).resolve().parents[1]/'resources/address_index.py'
    spec=importlib.util.spec_from_file_location('o25_civic_viewer',path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    d=m.search(addresses,limit=15,**kwargs)
    if d['source_sha256']!=geom['source_sha256']:raise ValueError('civic results belong to a different source generation')
    return d
def layers(geometry,resource_report=None,rule_report=None):
    info=context(geometry);out={}
    for path,key,field in [(resource_report,'resources','roles'),(rule_report,'restriction_summary','classifications')]:
        if path:
            d=json.loads(Path(path).read_text(encoding='utf8'))
            if (d.get('source_sha256'),d.get('geometry_sha256'))!=(info['source_sha256'],info['geometry_sha256']):raise ValueError('status layer belongs to another generation')
            out[key]={k:v['real_wire'] for k,v in d[field].items()} if key=='resources' else d[field]
    return out
def place_layer(geometry,index,frame,state):
    """Independent civic labels. Use only actual place nodes, no building centroids or addresses."""
    from contextlib import closing
    from PIL import Image, ImageDraw, ImageFont, PngImagePlugin
    from fontTools.ttLib import TTFont
    import os
    try:from .diagnostic import digest
    except ImportError:from diagnostic import digest
    with closing(sqlite3.connect(Path(geometry).resolve().as_uri()+'?mode=ro',uri=True)) as g, closing(sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        g.execute('BEGIN');db.execute('BEGIN');m=checked_meta(g)
        pin=json.loads(db.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])
        if (pin.get('source_sha256'),pin.get('index_sha256'))!=(m['source_sha256'],m.get('source_index_sha256')):raise ValueError('settlement/source edition mismatch')
        ax,ay,bx,by=g.execute('SELECT min(min(ax,bx)),min(min(ay,by)),max(max(ax,bx)),max(max(ay,by)) FROM segments').fetchone()
        with Image.open(frame) as src:
            if (src.info.get('Source SHA256'),src.info.get('Geometry SHA256'),src.info.get('Usage'))!=(m['source_sha256'],m['geometry_sha256'],'LAB / NON_DRIVABLE'):raise ValueError('wrong base frame')
            im=src.copy();tags=dict(src.info)
        w,h=im.size;top,bot=30,h-21;cx=(ax+bx)/2;cy=(ay+by)/2
        cos=math.cos(math.radians((ay+by)/2e7));f=min((w-28)/max(1,(bx-ax)*cos),(bot-top-28)/max(1,by-ay))*state['zoom']
        c=math.cos(math.radians(state['angle']));ss=math.sin(math.radians(state['angle']));d=ImageDraw.Draw(im);font=ImageFont.truetype(DEFAULT_FONT,14,layout_engine=ImageFont.Layout.BASIC)
        with TTFont(DEFAULT_FONT) as tt:chars=set(tt.getBestCmap())
        boxes=[]
        for xx,yy,name in db.execute("""SELECT lon_e7,lat_e7,coalesce(json_extract(tags,'$.name:uk'),json_extract(tags,'$.name')) FROM objects WHERE kind='node' AND lon_e7 BETWEEN ? AND ? AND lat_e7 BETWEEN ? AND ? AND json_extract(tags,'$.place') IN ('city','town','village','hamlet') ORDER BY CASE json_extract(tags,'$.place') WHEN 'city' THEN 0 WHEN 'town' THEN 1 ELSE 2 END,id""",(ax,bx,ay,by)):
            if not name or len(name)>80 or any(ord(ch) not in chars for ch in name):continue
            dx=(xx-cx)*cos*f;dy=(cy-yy)*f;x=round(w/2+state['pan'][0]+c*dx-ss*dy);y=round((top+bot)/2+state['pan'][1]+ss*dx+c*dy)
            b=d.textbbox((x+5,y-6),name,font=font,stroke_width=2)
            if b[0]<4 or b[1]<top+3 or b[2]>=w-4 or b[3]>=bot-3 or any(not(b[0]>a[2]+3 or a[0]>b[2]+3 or b[1]>a[3]+2 or a[1]>b[3]+2) for a in boxes):continue
            d.ellipse((x-2,y-2,x+2,y+2),fill='#f6b580');d.text((x+5,y-6),name,fill='white',stroke_width=2,stroke_fill='#442f29',font=font);boxes.append(b)
            if len(boxes)>=100:break
    meta=PngImagePlugin.PngInfo();tags['Settlements']='Source-labelled place nodes only; not destinations'
    for k,v in sorted(tags.items()):meta.add_text(k,v)
    with tempfile.NamedTemporaryFile(dir=Path(frame).parent,delete=False) as f:tmp=f.name
    try:
        im.save(tmp,format='PNG',pnginfo=meta,compress_level=9)
        with Image.open(tmp) as nextim:
            if nextim.tobytes()!=im.tobytes():raise ValueError('settlement readback')
        os.replace(tmp,frame)
    finally:Path(tmp).unlink(missing_ok=True)
    return {'settlement_labels':len(boxes),'png_sha256':digest(frame),'native_atlas':False,'road_permissions':0}
def open_viewer(geometry,addresses=None,places=None,resource_report=None,rule_report=None):
    import tkinter as tk
    from tkinter import filedialog,ttk,messagebox
    from PIL import Image,ImageTk
    info=context(geometry);extra=layers(geometry,resource_report,rule_report);root=tk.Tk();root.title('OMEGA 025 | LAB / NON_DRIVABLE')
    state={'zoom':1.,'angle':0.,'pan':(0,0)}; holder=tempfile.TemporaryDirectory(prefix='omega025viewer-');frame=Path(holder.name)/'frame.png'
    bar=ttk.Frame(root);bar.pack(fill='x');img=ttk.Label(root);img.pack()
    status=tk.StringVar();ttk.Label(root,textvariable=status,wraplength=900).pack()
    def redraw():
        r=render(geometry,frame,width=900,height=520,labels=True,**state)
        if places:place_layer(geometry,places,frame,state)
        with Image.open(frame) as im:p=ImageTk.PhotoImage(im)
        img.configure(image=p);img.image=p
        status.set(f"{info['profile']} | {r['segments_drawn']}/{r['segments']} segments | restrictions: {info['restrict_relations']} | relation member states: {info['member_states']} | road permissions: 0 | native Atlas: NO")
    def change(z=1,a=0,dx=0,dy=0,reset=False):
        state.update(zoom=1. if reset else max(.02,min(1000,state['zoom']*z)),angle=0. if reset else (state['angle']+a)%360,pan=(0,0) if reset else (state['pan'][0]+dx,state['pan'][1]+dy));redraw()
    for title,opts in [('−',{'z':.7}),('+',{'z':1.4}),('↶',{'a':-15}),('↷',{'a':15}),('←',{'dx':-90}),('→',{'dx':90}),('↑',{'dy':-60}),('↓',{'dy':60}),('Центр',{'reset':True})]:
        ttk.Button(bar,text=title,command=lambda q=opts:change(**q)).pack(side='left')
    def export():
        dest=filedialog.asksaveasfilename(defaultextension='.png',filetypes=[('PNG','*.png')]); 
        if dest:
            render(geometry,dest,width=900,height=520,labels=True,**state)
            if places:place_layer(geometry,places,dest,state)
    ttk.Button(bar,text='PNG',command=export).pack(side='left')
    if extra:ttk.Button(bar,text='Статуси',command=lambda:messagebox.showinfo('Докази та обмеження',json.dumps(extra,ensure_ascii=False,indent=2))).pack(side='left')
    if addresses:
        form=ttk.Frame(root);form.pack(); fields={}; results=tk.Text(root,width=105,height=5)
        for k,title in [('city','Місто'),('street','Вулиця'),('house','№')]:
            ttk.Label(form,text=title).pack(side='left');v=tk.StringVar();ttk.Entry(form,textvariable=v,width=20).pack(side='left');fields[k]=v
        def search():
            try:
                d=civic(geometry,addresses,**{k:v.get() for k,v in fields.items() if v.get()})
                lines=[f"{d['total']} записів; підтверджених маршрутних цілей: 0."]+[' / '.join(str(z[k]) for k in ('category','city','street','house') if z[k]) for z in d['items']]
                results.delete('1.0','end');results.insert('1.0','\n'.join(lines))
            except (sqlite3.Error,ValueError) as exc:messagebox.showerror('Пошук',str(exc))
        ttk.Button(form,text='Пошук (не маршрут)',command=search).pack(side='left');results.pack()
    try:redraw();root.mainloop()
    finally:holder.cleanup()
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('geometry');p.add_argument('--addresses');p.add_argument('--places');p.add_argument('--resource-report');p.add_argument('--rule-report');p.add_argument('--inspect',action='store_true');a=p.parse_args()
    if a.inspect:print(json.dumps({**context(a.geometry),**layers(a.geometry,a.resource_report,a.rule_report)},sort_keys=True))
    else:open_viewer(a.geometry,a.addresses,a.places,a.resource_report,a.rule_report)
