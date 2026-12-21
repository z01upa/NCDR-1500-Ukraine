"""Read real physical cells and label records through a generation-qualified provider.
Camera and labels are a diagnostic composition, not the stock Atlas scale/draw policy.
"""
import argparse,collections,contextlib,hashlib,json,math,struct,sys
from pathlib import Path
from PIL import Image,ImageDraw,ImageFont
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'provider'))
from resource_provider_028 import Provider,baseline
def need(x,m):
    if not x:raise ValueError(m)
def digest(b):return hashlib.sha256(b).hexdigest()
def recs(buf,n,level):
    off=0
    for i in range(n):
        need(off+17<=len(buf),'short header')
        typ,fl,sub,num,x,y,mask=struct.unpack_from('>BBHiiiB',buf,off);off+=17
        end=buf.find(b'\0',off,off+35);need(end>=off,'label exceeds profile');raw=buf[off:end];off=end+1
        need((num,sub,mask)==(2,0,1),'unsupported type profile')
        if level==0:
            need((typ,fl,raw)==(20,0,b'') and off+12<=len(buf),'wrong road record')
            u,v,dx,dy=struct.unpack_from('>iihh',buf,off);off+=12
            need((x,y)==(u,v) and (dx!=0 or dy!=0),'anchor/drift')
            yield (x,y,u+dx,v+dy),None
        elif level==1:
            need((typ,fl)==(195,7) and raw and off+16<=len(buf),'wrong label record')
            p=struct.unpack_from('>iiii',buf,off);off+=16
            need(p==(x,y,x,y) and all(32<=c<=126 for c in raw),'duplicate absolute label points or charset')
            yield p,raw.decode('ascii')
        else:raise ValueError('unexpected coarse content')
    need(off==len(buf),'trailing geometry')
class View:
    """Build only overhang-aware cell bounding boxes; frames stream just selected physical cells."""
    def __init__(self,provider):
        self.provider=provider
        with provider.open_member('FEA.INDEX') as f:d=json.loads(f.read())
        need(d['schema']=='o28/held-fea-from-physical-mp0/1' and d['native_atlas'] is False and not d['permissions_added'] and not d['real_s8'],'unsafe or unknown generation')
        self.labels={(r['cell'],r['ordinal']):r for r in d['search']}
        need(len(self.labels)==d['labels']==len(d['search']),'repeated physical label key')
        provider.qualify('MP0',d['mp0_sha256']);provider.qualify('RD',d['rd_sha256'])
        if d['search_manifest_sha256']:provider.qualify('SEARCH',d['search_manifest_sha256'])
        fea=self.fea=provider.open_fea('FEA',expected_sha256=d['fea_sha256'])
        self.city_names={int(k):v for k,v in (d['city_names'] or {}).items()}
        with provider.open_member('FEA',d['fea_sha256']) as f:
            head=f.read(404);levels=[struct.unpack_from('>19i',head,100+76*i) for i in range(4)]
        self.meta=d; self.index=[];seen=set()
        for level,(table,h) in enumerate(zip(fea.layers,levels,strict=True)):
            ox,oy,_,_,dx,dy,w,nh=h[:8];count=0
            for cell,row in enumerate(table):
                if not row[-1]:continue
                bb=None
                for ord,(s,label) in enumerate(recs(fea.cell(level,cell),row[-1],level)):
                    x,y,u,v=s;need((x-ox)//dx+w*((y-oy)//dy)==cell and 0<=x-ox<w*dx and 0<=y-oy<nh*dy,'wrong cell owner')
                    new=(min(x,u),min(y,v),max(x,u),max(y,v))
                    bb=new if bb is None else tuple(f(i,j) for f,i,j in zip((min,min,max,max),bb,new))
                    count+=1
                    if label is not None:
                        hit=self.labels[cell,ord];need(hit['name']==label and hit['anchor']==[x,y],'foreign label/placement');seen.add((cell,ord))
                self.index.append((level,cell,row[-1],bb))
            need(count==d['levels'][level]['records'],'wrong level census')
        need(seen==set(self.labels),'unbound labels')
        self.cx,self.cy=(levels[0][0]+levels[0][2])/2,(levels[0][1]+levels[0][3])/2
        self.z=.03;self.angle=0;self.layers=[True,True];self.focus=[];self.query=''
    def search(self,city='',road=''):
        city=city.strip().casefold();road=road.strip().casefold()
        rows=sorted((r for r in self.labels.values() if (not city or self.city_names.get(r['cty'],'').casefold()==city) and (not road or r['name'].casefold().startswith(road))),key=lambda r:(r['cty'],r['name'],r['rd']))
        self.focus=rows;self.query=' / '.join(filter(None,(city.upper(),road.upper())))
        if rows:
            xx=[r['anchor'][0] for r in rows];yy=[r['anchor'][1] for r in rows]
            self.cx,self.cy=(max(xx)+min(xx))/2,(min(yy)+max(yy))/2
            self.z=min(.65,360/max(1,max(yy)-min(yy)),570/max(1,max(xx)-min(xx)))
        return len(rows)
    def command(self,k):
        if k=='left':self.cx-=120/self.z
        elif k=='right':self.cx+=120/self.z
        elif k=='up':self.cy+=90/self.z
        elif k=='down':self.cy-=90/self.z
        elif k in ('+','-'):self.z=max(.001,min(8,self.z*(1.5 if k=='+' else 2/3)))
        elif k=='rotate':self.angle=(self.angle+30)%360
        elif k in ('roads','labels'):self.layers[int(k=='labels')]=not self.layers[int(k=='labels')]
        else:raise ValueError(k)
    def render(self):
        w,h=920,600;ang=math.radians(self.angle);c,s=math.cos(ang),math.sin(ang);lat=max(.05,math.cos(math.radians(self.cy/1e5)))
        def q(x,y):
            x=(x-self.cx)*self.z*lat;y=(y-self.cy)*self.z
            return w/2+c*x-s*y,h/2-s*x-c*y
        ex=(abs(c)*w+abs(s)*h)/(2*self.z*lat);ey=(abs(s)*w+abs(c)*h)/(2*self.z);box=(self.cx-ex,self.cy-ey,self.cx+ex,self.cy+ey)
        im=Image.new('RGB',(w,h),'#102433');d=ImageDraw.Draw(im);font=ImageFont.truetype('DejaVuSans.ttf',14);picked={(r['cell'],r['ordinal']) for r in self.focus};words=[];nr=nc=0
        for lv,ix,n,bb in self.index:
            if not self.layers[lv] or bb[0]>box[2] or bb[1]>box[3] or bb[2]<box[0] or bb[3]<box[1]:continue
            nc+=1
            for ordinal,(shape,label) in enumerate(recs(self.fea.cell(lv,ix),n,lv)):
                x,y,u,v=shape;pa,pb=q(x,y),q(u,v)
                if label is None:
                    if max(pa[0],pb[0])<0 or max(pa[1],pb[1])<0 or min(pa[0],pb[0])>w or min(pa[1],pb[1])>h:continue
                    d.line((pa,pb),fill='#7ebbbb',width=2);nr+=1
                elif 0<pa[0]<w-12 and 48<pa[1]<h-35:words.append(((ix,ordinal) not in picked,label,pa))
        occupied=[];drawn=0
        for normal,word,(x,y) in sorted(words):
            b=d.textbbox((x+6,y-9),word,font=font);bx=(b[0]-3,b[1]-2,b[2]+4,b[3]+2)
            if any(not (bx[2]<k[0] or bx[0]>k[2] or bx[3]<k[1] or bx[1]>k[3]) for k in occupied):continue
            occupied.append(bx);d.ellipse((x-2,y-2,x+2,y+2),fill='#f0b56a');d.rectangle(bx,fill='#163345');d.text((x+6,y-9),word,font=font,fill='#dbe7e7' if normal else '#ffcd71');drawn+=1
        d.rectangle((0,0,w,39),fill='#081925');d.text((10,10),f'LAB / NON_DRIVABLE   |   {getattr(self,"layer_caption","FEA 20 + 195")}   |   {self.query or "H26"}   |   NOT ATLAS',font=font,fill='white')
        d.rectangle((0,h-31,w,h),fill='#081925');d.text((10,h-24),'© OpenStreetMap contributors · ODbL 1.0   |   '+getattr(self,'footer','Street-label anchors, not vehicle destinations'),font=font,fill='white')
        return im,dict(physical_cells_read=nc,strokes=nr,labels=drawn,pixel_sha256=digest(im.tobytes()))
def window(view,city,road,smoke=False):
    import tkinter as tk
    from tkinter import ttk,filedialog
    from PIL import ImageTk
    root=tk.Tk();root.title('OMEGA 028  |  LAB / NON_DRIVABLE');bar=ttk.Frame(root);bar.pack()
    town=ttk.Combobox(bar,values=sorted(view.city_names.values()),width=14);town.set(city);town.pack(side='left')
    name=ttk.Entry(bar,width=20);name.insert(0,road);name.pack(side='left');canvas=ttk.Label(root);canvas.pack();tr=[]
    def paint():
        im,m=view.render();tr.append(m['pixel_sha256']);canvas.pic=ImageTk.PhotoImage(im);canvas.configure(image=canvas.pic)
    def find():view.search(town.get(),name.get());paint()
    def push(k):view.command(k);paint()
    def save():
        dest=filedialog.asksaveasfilename(defaultextension='.png')
        if dest:view.render()[0].save(dest,'PNG')
    bs=[ttk.Button(bar,text='Find',command=find)]+[ttk.Button(bar,text=k,command=lambda a=k:push(a)) for k in ('left','right','up','down','+','-','rotate','roads','labels')]+[ttk.Button(bar,text='PNG',command=save)]
    for b in bs:b.pack(side='left')
    find();root.update()
    if smoke:
        visible=bool(root.winfo_viewable());shape=[canvas.winfo_width(),canvas.winfo_height()]
        for i in (2,5,7,8,9):bs[i].invoke();root.update()
        need(visible and shape[0]>=920 and len(set(tr))>=5,'Tk did not map or controls did not change canvas');root.destroy()
        return dict(tk_mapped=visible,canvas=shape,button_callbacks=5,distinct_frames=len(set(tr)),physical_display=False)
    root.mainloop()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repo');p.add_argument('bundle');p.add_argument('edition_pin');p.add_argument('--city',default='KHARKIV');p.add_argument('--road',default='KOSMICHNA');p.add_argument('--png');p.add_argument('--tk',action='store_true');p.add_argument('--tk-smoke',action='store_true');a=p.parse_args()
    with baseline(a.repo).Bundle(a.repo,a.bundle,a.edition_pin) as b:
        v=View(Provider(b));n=v.search(a.city,a.road)
        if a.tk_smoke or a.tk:print(json.dumps(window(v,a.city,a.road,a.tk_smoke)));return
        im,m=v.render()
        if a.png:
            with open(a.png,'xb') as f:im.save(f,'PNG')
        print(json.dumps(dict(m,street_label_matches=n,source='ACTUAL_FEA_VIA_HOST_PROVIDER',real_route=False,native_atlas=False)))
if __name__=='__main__':main()
