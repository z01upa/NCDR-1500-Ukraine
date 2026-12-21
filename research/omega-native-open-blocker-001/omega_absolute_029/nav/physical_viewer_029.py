"""Read registered physical FEA/scales and optionally focus a physically resolved city/street through O29 resource provider."""
import argparse, hashlib, json, os, re, struct, sys, tempfile
from pathlib import Path
import multiscale_029 as ms

def focus(repo,entry,city,street,provider_dir):
    ms.setup(repo);sys.path.insert(0,str(Path(provider_dir).resolve()))
    from cross_resource_session_029 import modules, CrossResourceSession
    provider,_=modules(repo)
    with provider.baseline(repo).Bundle(repo,entry['search_bundle'],entry['edition_sha256']) as b,CrossResourceSession(repo,provider.Provider(b)) as sv:
        if 'RELOCATED.S7' in b.keys() or not street:
            from dated_focus_029 import focus as dated_focus
            if not city.isascii() or not street.isascii():
                need=ms.need; need(entry.get('search_manifest_sha256') and entry.get('resource_dir') and entry.get('source_fields') and entry.get('search_dir'),'no qualified Unicode alias source')
                sys.path.insert(0,str(Path(entry['resource_dir']).resolve()));from read_domains029 import Index,key
                idx=Index(Path(repo),Path(entry['search_dir']),entry['search_manifest_sha256'],Path(entry['source_fields']))
                info=json.loads((Path(entry['search_dir'])/'EDITION.json').read_bytes())
                for role in ('RD','CL','CT','RT','RL','CTY'):
                    filename=role+'.NON_DRIVABLE.'+('raw' if role=='RD' else 'zip1')
                    need(info['files'][filename]==b.bind(role).sha256,'foreign civic alias edition')
                cid=idx.ids.get(key(city));need(cid is not None,'unknown Unicode city alias')
                if street:
                    hits=idx.find(city,street);need(len(hits)==1,'unknown or ambiguous Unicode street alias');street=hits[0]['wire_name']
                city=idx.owners[cid]['name:en']
            return dated_focus(repo,sv,b,entry,city,street)
        generation=b.bind('FEA');need=ms.need;ans=sv.find(city,street)
        need(ans['match'] and not ans.get('native',True) and ans.get('fea',{}).get('label_witnesses') and ans['fea'].get('geometry_witnesses'),'no confirmed physical FEA anchor for this street')
        # Do not rely on a receipt tying a coarse overlay to a street in an unrelated base:
        # compare every byte of the old and new lower physical streams, excluding frame pointers/maxima.
        with sv.provider.open_member('FEA',generation.sha256) as old,open(entry['fea'],'rb') as new:
            oh=old.read(404);nh=new.read(404);end=struct.unpack_from('>I',oh,400)[0]
            need(ms.pin(entry['fea'])==entry['fea_sha256'] and oh[:92]==nh[:92] and oh[100:328]==nh[100:328] and end==struct.unpack_from('>I',nh,400)[0],'unrelated FEA overlay generation')
            left=end-404
            while left>0:
                n=min(left,65536);a,bv=old.read(n),new.read(n);need(len(a)==n and a==bv,'lower stream does not match search generation');left-=n
        hit=ans['match'];box=hit['rd_bbox'];return (box[0]+box[2]/2,box[1]+box[3]/2),dict(city=hit['city'],street=hit['street'],rd=hit['rd'],physical_label_count=len(ans['fea']['label_witnesses']),physical_road_stroke_witnesses=len(ans['fea']['geometry_witnesses']),base_fea_sha256=generation.sha256,edition_sha256=sv.provider.pin),dict(ans['fea'],label=hit['city']+' / '+hit['street'])
def frame(repo,entry,level,scale,out,angle,zoom,pan,city='',street='',provider_dir=None):
    ms.setup(repo);need=ms.need;need(not street or city,'street search requires an administrative owner')
    centre=None;proof=None;overlay=None
    if city:
        need(provider_dir and entry.get('search_bundle') and entry.get('edition_sha256'),'no qualified regional search attachment')
        centre,proof,overlay=focus(repo,entry,city,street,provider_dir)
    with open(entry['fea'],'rb') as f:
        h=f.read(404);x,y,X,Y=struct.unpack_from('>4i',h,100)
    if centre:pan=(pan[0]+centre[0]-(x+X)/2,pan[1]+centre[1]-(y+Y)/2)
    result=ms.render(repo,entry['fea'],entry['fea_sha256'],level,scale,out,angle,zoom,pan,overlay=overlay if level==0 else None)
    return dict(result,physical_search=proof)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','registry','registry_sha256','region'):p.add_argument(k)
    p.add_argument('--level',type=int,default=3);p.add_argument('--scale',type=int,default=200000);p.add_argument('--angle',type=float,default=0);p.add_argument('--zoom',type=float,default=1);p.add_argument('--pan',nargs=2,type=float,default=(0,0));p.add_argument('--city',default='');p.add_argument('--street',default='');p.add_argument('--provider-dir');p.add_argument('--png');p.add_argument('--tk',action='store_true');a=p.parse_args()
    ms.need(ms.pin(a.registry)==a.registry_sha256,'unqualified registry');reg=json.loads(Path(a.registry).read_bytes());entry=reg[a.region]
    if not a.tk:
        ms.need(a.png,'--png output required');print(json.dumps(frame(a.repo,entry,a.level,a.scale,a.png,a.angle,a.zoom,a.pan,a.city,a.street,a.provider_dir),sort_keys=True));return
    import tkinter as tk
    from tkinter import ttk,filedialog
    from PIL import Image,ImageTk
    root=tk.Tk();root.title('Physical FEA · LAB / NON_DRIVABLE');bar=ttk.Frame(root);bar.pack();current=tk.StringVar(value=a.region);scale=tk.IntVar(value=a.scale);city=tk.StringVar(value=a.city);street=tk.StringVar(value=a.street);angle=a.angle;zoom=a.zoom;px,py=a.pan
    area=ttk.Label(root);message=tk.StringVar();levels={50:0,1000:1,10000:2,200000:3}
    def paint():
        try:
            with tempfile.TemporaryDirectory() as t:
                dest=Path(t)/'frame.png';f=frame(a.repo,reg[current.get()],levels[scale.get()],scale.get(),dest,angle,zoom,[px,py],city.get(),street.get(),a.provider_dir)
                with Image.open(dest) as im:area.last=im.copy()
            area.pic=ImageTk.PhotoImage(area.last);area.configure(image=area.pic);message.set(f"{f['records']} physical records | LAB / NON_DRIVABLE")
        except (ValueError,KeyError,OSError) as e:
            area.last=None;area.configure(image='');message.set(str(e))
    def step(cmd):
        nonlocal px,py,angle,zoom
        if cmd=='left':px-=500/zoom
        if cmd=='right':px+=500/zoom
        if cmd=='up':py+=500/zoom
        if cmd=='down':py-=500/zoom
        if cmd=='+':zoom=min(64,zoom*1.5)
        if cmd=='-':zoom=max(.125,zoom/1.5)
        if cmd=='rotate':angle+=30
        paint()
    for val,opts in ((current,sorted(reg)),(scale,list(levels))):
        box=ttk.Combobox(bar,textvariable=val,values=opts,state='readonly',width=13);box.pack(side='left');box.bind('<<ComboboxSelected>>',lambda _:paint())
    for k in ('left','right','up','down','+','-','rotate'):ttk.Button(bar,text=k,command=lambda k=k:step(k),width=5).pack(side='left')
    sr=ttk.Frame(root);sr.pack()
    for t,v in [('Settlement',city),('Street',street)]:ttk.Label(sr,text=t).pack(side='left');ttk.Entry(sr,textvariable=v).pack(side='left')
    ttk.Button(sr,text='Find',command=paint).pack(side='left')
    def save():
        if getattr(area,'last',None) is not None:
            s=filedialog.asksaveasfilename(defaultextension='.png')
            if s:area.last.save(s,'PNG')
    ttk.Button(sr,text='PNG',command=save).pack(side='left');area.pack();ttk.Label(root,textvariable=message).pack();paint();root.mainloop()
if __name__=='__main__': main()
