"""Search official LAB civic records and highlight *physically reread* street strokes. No destination/route."""
import argparse,hashlib,json,math,sqlite3,sys
from contextlib import ExitStack,closing
from pathlib import Path
from PIL import Image,ImageDraw,ImageFont
from view_027 import View,digest,require
class Screen:
    def __init__(self,view,db,search):
        self.view,self.db,self.searcher=view,db,search; self.mark={};self.label='';self.result=None;self.angle=0.
        a=view.rows[len(view.rows)//2][5];self.cx=(a[0]+a[2])/2;self.cy=(a[1]+a[3])/2;self.scale=1.
    def search(self,city,road):
        res=self.searcher.road(city,road);self.mark={};self.label='';self.result=res
        require(res['vehicle'] is False and res['s8'] is False and res['route_target'] is False,'unsafe address result')
        lay=self.searcher.m['layout'];require(lay in ('a','b'),'undetermined edition')
        for r in res['physical']:
            fields=self.db.execute(f'select cell,ordinal,x,y,u,v,p{lay},s{lay} from strokes where key=?',(r['key'],)).fetchone()
            require(fields is not None and (fields[-2],fields[-1])==(r['panel'],r['slot']) and tuple(map(tuple,r['xy_e5']))==(fields[2:4],fields[4:6]),'unbound search output')
            self.mark[fields[:2]]=fields[2:6]
        if self.mark:
            self.label=road;ss=list(self.mark.values());xx=[v for x,y,u,z in ss for v in (x,u)];yy=[v for x,y,u,z in ss for v in (y,z)]
            self.cx=(min(xx)+max(xx))/2;self.cy=(min(yy)+max(yy))/2
            self.scale=min(760/max(50,(max(xx)-min(xx))*self.lon_scale()),440/max(50,max(yy)-min(yy)));self.angle=0.
        return len(self.mark)
    def lon_scale(self):return max(.01,math.cos(math.radians(self.cy/100000)))
    def command(self,k):
        if k in ('Left','Right'):self.cx+=(1 if k=='Right' else -1)*100/self.scale/self.lon_scale()
        elif k in ('Up','Down'):self.cy+=(1 if k=='Up' else -1)*100/self.scale
        elif k in ('+','-'):self.scale=max(.1,min(30,self.scale*(1.5 if k=='+' else 1/1.5)))
        elif k=='r':self.angle=(self.angle+30)%360
    def frame(self):
        w,h=920,600;a=math.radians(self.angle);c,s=math.cos(a),math.sin(a)
        ex=(abs(c)*w+abs(s)*h)/2/self.scale/self.lon_scale();ey=(abs(s)*w+abs(c)*h)/2/self.scale
        box=(math.floor(self.cx-ex),math.floor(self.cy-ey),math.ceil(self.cx+ex),math.ceil(self.cy+ey))
        hits,metrics=self.view.query(box)
        def screen(x,y):
            dx=(x-self.cx)*self.scale*self.lon_scale();dy=(y-self.cy)*self.scale
            return (w/2+c*dx-s*dy,h/2-s*dx-c*dy)
        im=Image.new('RGB',(w,h),'#142a37');d=ImageDraw.Draw(im);focus=[]
        for ci,idx,stroke in hits:
            x,y,u,v=stroke;pix=(screen(x,y),screen(u,v));d.line(pix,fill='#889fa4',width=2)
            if (ci,idx) in self.mark:
                require(stroke==self.mark[ci,idx],'search and physically decoded cell disagree');focus.append(pix)
        for pp in focus:d.line(pp,fill='#ffc65a',width=4)
        font=ImageFont.truetype('DejaVuSans.ttf',15)
        d.rectangle((0,0,w,39),fill='#0b1722');d.text((12,10),f'LAB / NON_DRIVABLE    |    {self.label or "TYPE-20"}    |    {len(focus)} street strokes    |    NOT ATLAS',font=font,fill='white')
        d.rectangle((0,h-33,w,h),fill='#0b1722');d.text((12,h-25),'© OpenStreetMap contributors · ODbL 1.0   |   Street highlight, not a vehicle endpoint',font=font,fill='white')
        return im,dict(metrics,selected=len(focus),street_total=len(self.mark))
def open_screen(config,stack):
    d=json.loads(Path(config).read_bytes());sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'resources'))
    from civic_s7_read_027 import Search
    def checked(k):
        p,pin=d[k];require(digest(p)==pin,'wrong '+k);return p
    idx=stack.enter_context(open(checked('view'),'rb'));wire=stack.enter_context(open(checked('wire'),'rb'));v=View(idx,wire)
    require(v.pin==d['wire'][1],'physical/index mismatch')
    db=stack.enter_context(closing(sqlite3.connect(Path(checked('lookup')).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)))
    search=stack.enter_context(closing(Search(d['repo'],*d['civic'],*d['mp0'],*d['s7'])))
    return Screen(v,db,search)
def run(config,city,street,out,interactive):
    with ExitStack() as st:
        v=open_screen(config,st)
        if interactive:
            import tkinter as tk
            from tkinter import ttk
            from PIL import ImageTk
            root=tk.Tk();root.title('OMEGA 027 • LAB / NON_DRIVABLE');bar=ttk.Frame(root);bar.pack()
            ce=ttk.Entry(bar);ce.insert(0,city);ce.pack(side='left');re=ttk.Entry(bar);re.insert(0,street);re.pack(side='left')
            label=ttk.Label(root);label.pack()
            def redraw():
                img,metrics=v.frame();label.image=ImageTk.PhotoImage(img);label.configure(image=label.image)
            def search():v.search(ce.get(),re.get());redraw()
            def command(k):v.command(k);redraw()
            def save():
                from tkinter.filedialog import asksaveasfilename
                dest=asksaveasfilename(defaultextension='.png',filetypes=[('PNG','*.png')])
                if dest:v.frame()[0].save(dest,'PNG')
            ttk.Button(bar,text='Знайти',command=search).pack(side='left')
            for k in ('Left','Right','Up','Down','+','-','r'):
                ttk.Button(bar,text=k,command=lambda k=k:command(k)).pack(side='left')
            ttk.Button(bar,text='PNG',command=save).pack(side='left');search();root.mainloop();return {'mode':'interactive'}
        require(v.search(city,street)>0,'no selected physical street for proof');states={}
        for k in ('selected','Right','+','r'):
            if k!='selected':v.command(k)
            im,metrics=v.frame();states[k]=dict(metrics,pixel_sha256=hashlib.sha256(im.tobytes()).hexdigest())
            if out and k=='selected':
                with Path(out).open('xb') as f:im.save(f,'PNG')
        require(len({s['pixel_sha256'] for s in states.values()})==4 and states['selected']['street_total']==states['selected']['selected'],'no camera response or partial street')
        n=v.search('NOT-A-CITY','NOT-A-ROAD');im,m=v.frame();require(n==m['selected']==0,'stale street highlight')
        return dict(schema='o27/physical-street-frame/1',mode='headless Pillow consumer',city=city,street=street,frames=states,empty_query_cleared=True,desktop_observed=False,real_s8=False,native_atlas=False)
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('config');a.add_argument('city');a.add_argument('street');a.add_argument('--png');a.add_argument('--interactive',action='store_true');q=a.parse_args();print(json.dumps(run(q.config,q.city,q.street,q.png,q.interactive),sort_keys=True,indent=2,ensure_ascii=False))
