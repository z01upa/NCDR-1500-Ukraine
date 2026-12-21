"""Select actual regional held FEA frames through physically separate immutable provider generations."""
import argparse,contextlib,json,sys
from pathlib import Path
from viewer_028 import baseline,Provider,View,need,recs
from fea_container_028 import write_new,pin
class RegionView(View):
    def __init__(self,provider,repo,receipt):
        self.layer_caption='FEA TYPE 20';self.footer='Dated geometry only; no verified street labels or driving route';self.provider=provider;self.profile=receipt['profile'];self.layers=[True,False];self.angle=0;self.z=.02;self.labels={};self.focus=[];self.city_names={};self.query=self.profile.upper()
        self.fea=f=provider.open_fea('FEA',expected_sha256=receipt['fea_sha256'])
        need(receipt['drivable'] is False and receipt['native_atlas'] is False and receipt['dated_mp0_dependency']=='NOT_QUALIFIED','unsafe dated summary')
        self.index=[];total=0
        for c,row in enumerate(f.layers[0]):
            if not row[3]:continue
            xs=[];ys=[]
            for (x,y,u,v),lab in recs(f.cell(0,c),row[3],0):xs.extend((x,u));ys.extend((y,v));total+=1
            self.index.append((0,c,row[3],(min(xs),min(ys),max(xs),max(ys))))
        need(len(self.index)==receipt['occupied'] and total==receipt['type20_records'],'dated census drift')
        # Center the initial camera on a real occupied cell even for disjoint city windows.
        target=min(self.index,key=lambda r:(-r[2],r[1]))[-1];self.cx=(target[0]+target[2])/2;self.cy=(target[1]+target[3])/2;self.z=.16
    def search(self,city='',road=''):
        if road.strip():self.query=self.profile.upper()+'   |   NO PHYSICAL STREET LABELS IN THIS DATED FRAME'
        return 0
def build(repo,packs,receipts,products):
    regs=baseline(repo);entries={}
    for rec in sorted(Path(receipts).glob('REGIONAL-FEA-*.json')):
        d=json.loads(rec.read_bytes());s=rec.stem.removeprefix('REGIONAL-FEA-');p=Path(products)/('region-'+s)/'REGION.NON_DRIVABLE.fealab'
        ed=Path(packs)/s;ep=regs.pack(repo,ed,s,d['geometry_sha256'],'fea',{'FEA':(p,p.stat().st_size,d['fea_sha256']),'REGION.STATUS':(rec,rec.stat().st_size,pin(rec))})
        entries[s]={'edition_pin':ep,'receipt_sha256':pin(rec),'bundle':s}
    need(set(entries)=={'kharkiv','pisochyn','dnipro','kryvyi-rih','union'},'missing profile');out=Path(packs)/'REGIONS.json';write_new(out,(json.dumps(entries,sort_keys=True)+'\n').encode());return pin(out)
def openv(repo,path,reg,st):
    adr=path/ reg['bundle'];need(adr.parent.resolve()==path.resolve(),'path outside configured output')
    b=st.enter_context(baseline(repo).Bundle(repo,adr,reg['edition_pin']));pv=Provider(b)
    with pv.open_member('REGION.STATUS',reg['receipt_sha256']) as f:r=json.loads(f.read())
    return RegionView(pv,repo,r)
def use(repo,packs,registry_pin,action,profile,png=None):
    packs=Path(packs);dfile=packs/'REGIONS.json';need(pin(dfile)==registry_pin,'wrong catalog');d=json.loads(dfile.read_bytes())
    with contextlib.ExitStack() as st:
        if action=='tk':
            import tkinter as tk
            from tkinter import ttk,filedialog
            from PIL import ImageTk
            root=tk.Tk();root.title('Regional FEA · LAB / NON_DRIVABLE');bar=ttk.Frame(root);bar.pack()
            selected=tk.StringVar(value=profile);box=ttk.Combobox(bar,textvariable=selected,values=sorted(d),state='readonly');box.pack(side='left');current=[None];area=ttk.Label(root);area.pack()
            def paint():
                im,_=current[0].render();area.pic=ImageTk.PhotoImage(im);area.configure(image=area.pic)
            def load(event=None):st.close();current[0]=openv(repo,packs,d[selected.get()],st);paint()
            def step(k):current[0].command(k);paint()
            def save():
                dest=filedialog.asksaveasfilename(defaultextension='.png')
                if dest:current[0].render()[0].save(dest,'PNG')
            for k in ('left','right','up','down','+','-','rotate','roads'):ttk.Button(bar,text=k,command=lambda k=k:step(k)).pack(side='left')
            ttk.Button(bar,text='PNG',command=save).pack(side='left');box.bind('<<ComboboxSelected>>',load);load();root.mainloop();return
        result={}
        for key in sorted(d) if action=='check' else [profile]:
            st.close();v=openv(repo,packs,d[key],st);im,m=v.render();need(m['strokes']>0 and not m['labels'],'unexpected dated display');v.command('rotate');_,again=v.render();need(again['pixel_sha256']!=m['pixel_sha256'],'no actual camera change');result[key]=dict(initial=m,turned=again,edition_pin=d[key]['edition_pin'])
            if png and key==profile:
                with open(png,'xb') as f:im.save(f,'PNG')
        return dict(data=result,tk_verified=False,display='Pillow camera and independent physical provider, not OEM Atlas',scope='Dated geometry only; no date-qualified street-name search claimed. Use the historic H26 physical SEARCH bundle independently.')
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('action',choices=['pack','render','check','tk']);ap.add_argument('repo');ap.add_argument('packs');ap.add_argument('--receipts');ap.add_argument('--products');ap.add_argument('--registry-pin');ap.add_argument('--profile',default='kharkiv');ap.add_argument('--png');a=ap.parse_args()
    print(json.dumps(build(a.repo,a.packs,a.receipts,a.products) if a.action=='pack' else use(a.repo,a.packs,a.registry_pin,a.action,a.profile,a.png),sort_keys=True,indent=2))
