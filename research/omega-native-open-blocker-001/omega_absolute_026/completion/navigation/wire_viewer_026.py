"""LAB / NON_DRIVABLE. View verified DETACHED type-20 cells, not an Atlas frame."""
import argparse, hashlib, json, math, sqlite3, sys, unicodedata
from pathlib import Path
from contextlib import closing
import numpy as np
from PIL import Image,ImageDraw,ImageFont
def no(c,msg):
    if not c:raise ValueError(msg)
def ro(p):return sqlite3.connect(Path(p).resolve().as_uri()+'?mode=ro',uri=True)
def norm(x):return unicodedata.normalize('NFC',x.strip()).casefold()
class WireScreen:
    def __init__(self,base,geometry,wire,pin,source_index=None):
        d=Path(base)/'research/omega-native-open-blocker-001/omega_absolute_026/navigation';sys.path.insert(0,str(d))
        from read_strokes import verify,cells
        wire=Path(wire);m=json.loads((wire/'manifest.json').read_bytes())
        result=verify(geometry,wire,expected=pin);self.gate=result
        self.shapes=np.array([s for c,i,s in cells(wire/'TYPE20.NON_DRIVABLE.labparts',m)],dtype='int64').reshape(-1,2,2)
        no(len(self.shapes)>0,'empty geometry')
        self.lo=self.shapes.min(axis=(0,1));self.hi=self.shapes.max(axis=(0,1));self.mid=(self.lo+self.hi)*.5
        self.names={};self.limit=100
        with closing(ro(geometry)) as db:
            meta=dict(db.execute('select k,v from meta'))
            for name,x,y in db.execute('select w.name,s.ax,s.ay from ways w join segments s on s.way_id=w.id where w.name is not null and w.name != ? and s.ordinal=0 order by w.id',('',)):
                self.names.setdefault(('street',norm(name)),[]).append((name,x/100,y/100))
            self.limits=dict(db.execute('select disposition,count(*) from policies group by disposition'))
            self.member_states=dict(db.execute('select state,count(*) from members group by state'))
        if source_index:
            with closing(ro(source_index)) as db:
                r=json.loads(db.execute("select value from manifest where key='receipt'").fetchone()[0])
                no((r['source_sha256'],r['index_sha256'])==(meta['source_sha256'],meta['source_index_sha256']),'place edition mismatch')
                for x,y,n in db.execute("""select lon_e7,lat_e7,coalesce(json_extract(tags,'$.name:uk'),json_extract(tags,'$.name')) from objects where kind='node' and json_extract(tags,'$.place') in ('city','town','village','hamlet') order by id"""):
                    if n and np.all(self.lo<=[x/100,y/100]) and np.all([x/100,y/100]<=self.hi):self.names.setdefault(('settlement',norm(n)),[]).append((n,x/100,y/100))
        self.pan=np.array([0.,0.]);self.zoom=1.;self.angle=0.;self.marker=None
        font_path='/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'
        self.font=ImageFont.truetype(font_path,12,layout_engine=ImageFont.Layout.BASIC)
        from fontTools.ttLib import TTFont
        with TTFont(font_path) as tt:self.cmap=set(tt.getBestCmap())
    def search(self,kind,name):
        matches=self.names.get((kind,norm(name)),[]);self.marker=matches[0] if len(matches)==1 else None
        return len(matches)
    def key(self,key):
        if key=='home':self.pan[:]=0;self.zoom=1.;self.angle=0.;self.marker=None
        elif key in ('+','-'):self.zoom=min(16,max(.25,self.zoom*(1.4 if key=='+' else 1/1.4)))
        elif key=='r':self.angle=(self.angle+30)%360
        elif key in ('up','down','left','right'):self.pan+=dict(up=[0,-45],down=[0,45],left=[-45,0],right=[45,0])[key]
    def frame(self):
        sz=(800,440);lat=math.cos(math.radians(self.mid[1]/1e5))
        f=min(760/max(1,(self.hi[0]-self.lo[0])*lat),340/max(1,self.hi[1]-self.lo[1]))*self.zoom
        a=math.radians(self.angle);M=np.array([[lat*math.cos(a),lat*math.sin(a)],[math.sin(a),-math.cos(a)]])*f
        def proj(v):return np.rint((v-self.mid)@M+self.pan+[400,226]).astype(int)
        xy=proj(self.shapes);mins=xy.min(axis=1);maxs=xy.max(axis=1)
        visible=(maxs[:,0]>=0)&(maxs[:,1]>=0)&(mins[:,0]<sz[0])&(mins[:,1]<sz[1])
        im=Image.new('RGB',sz,'#101621');d=ImageDraw.Draw(im)
        for x,y,u,v in xy[visible].reshape(-1,4).tolist():d.line((x,y,u,v),fill='#a3bcbf')
        if self.marker and all(ord(ch) in self.cmap for ch in self.marker[0]):
            name,x,y=self.marker;px,py=proj([x,y]);d.ellipse((px-3,py-3,px+3,py+3),fill='orange');d.text((px+5,py),name,font=self.font,fill='white',stroke_width=1,stroke_fill='black')
        d.rectangle((0,0,800,23),fill='#193043');d.text((8,4),'LAB / NON_DRIVABLE | detached FEA type 20 | © OpenStreetMap contributors',font=self.font,fill='white')
        d.rectangle((0,415,800,440),fill='#193043');d.text((8,422),f"{self.gate['records']} strokes | {sum(self.gate['holds'].values())} geometry holds | unconfirmed policies: {sum(self.limits.values())} | NOT ATLAS",font=self.font,fill='white')
        return im
def demo(base,g,wire,pin,src,out,interactive=False):
    if not interactive:
        import matplotlib;matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.backend_bases import KeyEvent
    from matplotlib.widgets import TextBox
    v=WireScreen(base,g,wire,pin,src);fig,ax=plt.subplots(figsize=(9,6));fig.subplots_adjust(bottom=.24);ax.axis('off')
    artist=ax.imshow(v.frame());status=ax.set_title('LAB / NON_DRIVABLE');dest=Path(out)
    def redraw():
        artist.set_data(v.frame());fig.canvas.draw()
    def key(e):
        if e.key=='e':v.frame().save(dest)
        else:v.key(e.key);redraw()
    fig.canvas.mpl_connect('key_press_event',key)
    box=TextBox(fig.add_axes([.18,.08,.7,.06]),'Exact search')
    def search(text):
        kind,_,name=text.partition(':');n=v.search(kind,name);status.set_text(f'{kind}: {n} source matches | route targets: 0');redraw()
    box.on_submit(search)
    if interactive:plt.show();return {'interactive':True}
    def rgb():fig.canvas.draw();return hashlib.sha256(fig.canvas.buffer_rgba()).hexdigest()
    initial=rgb();states={}
    for k in ('right','+','r','home','e'):
        fig.canvas.callbacks.process('key_press_event',KeyEvent('key_press_event',fig.canvas,key=k));states[k]=rgb()
    no(len({initial,states['right'],states['+'],states['r']})==4 and initial==states['home'],'camera readback')
    tests={}
    for kind,name in [('street','Космічна вулиця'),('settlement','Харків'),('street','__no_such_street__')]:
        box.set_val(kind+':'+name);tests[kind+':'+name]=status.get_text()
    no(not tests['street:Космічна вулиця'].startswith('street: 0 ') and not tests['settlement:Харків'].startswith('settlement: 0 ') and '0 source matches' in tests['street:__no_such_street__'],'search controls')
    with Image.open(dest) as im:no(im.size==(800,440),'export size')
    plt.close(fig)
    return dict(mode='Matplotlib Agg actual canvas and widget callbacks, not desktop display',source=pin,wire=v.gate,member_states=v.member_states,policies=v.limits,camera_pixel_sha256=states,home_rgba=initial,queries=tests,export_sha256=hashlib.sha256(dest.read_bytes()).hexdigest(),real_desktop=False,native_atlas=False,road_permissions=0)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base');p.add_argument('geometry');p.add_argument('wire');p.add_argument('geometry_sha');p.add_argument('source_index');p.add_argument('out');p.add_argument('--interactive',action='store_true');a=p.parse_args();print(json.dumps(demo(a.base,a.geometry,a.wire,a.geometry_sha,a.source_index,a.out,a.interactive),sort_keys=True,indent=2,ensure_ascii=False))
