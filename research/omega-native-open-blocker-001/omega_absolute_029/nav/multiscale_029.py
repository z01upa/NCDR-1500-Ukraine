"""OMEGA 029 authored FEA display layers; offline only. All scales are diagnostic, never Atlas."""
import argparse, collections, contextlib, hashlib, json, math, os, sqlite3, struct, sys, tempfile, zlib
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
R='research/omega-native-open-blocker-001'
SH=struct.Struct('>BBHiiiBBiihh')
CLASSES={'motorway','trunk','primary'}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def pin(path):
    with open(path,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def setup(repo):
    root=Path(repo).resolve()/R
    for d in ('omega_absolute_028/navigation','omega_absolute_028/provider','omega_absolute_007/graph-atlas'):
        p=str(root/d)
        if p not in sys.path:sys.path.insert(0,p)
    return root
def steps(x):
    q,r=divmod(x,100);return q+int(r>50 or (r==50 and q%2))
def key(a,b):return (a,b) if a<=b else (b,a)
@contextlib.contextmanager
def reader(repo,fea,sha):
    from resource_provider_028 import Provider,baseline
    p=Path(fea);mod=baseline(repo)
    with tempfile.TemporaryDirectory() as t:
        gen=Path(t)/'graphic.NON_DRIVABLE';ep=mod.pack(repo,gen,'nav029',sha,'fea',{'FEA':(p,p.stat().st_size,sha)})
        with mod.Bundle(repo,gen,ep) as b:
            prov=Provider(b);f=prov.open_fea('FEA',expected_sha256=sha)
            with prov.open_member('FEA',sha) as fh:h=fh.read(404)
            yield f,[struct.unpack_from('>19i',h,100+i*76) for i in range(4)],h
def expected_pair(root,profile,src,fea):
    if profile=='h26':
        accepted={json.loads((root/f'omega_absolute_028/navigation/H26-FEA-{e}.json').read_bytes())['fea_sha256'] for e in 'AB'}
        need(src=='328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2' and fea in accepted,'wrong H26 source/FEA')
    else:
        name={'multiregion-windows':'union','kryvyi-rih':'kryvyi-rih','pisochyn':'pisochyn','dnipro':'dnipro','kharkiv':'kharkiv'}.get(profile)
        need(name,'unknown dated profile')
        rec=json.loads((root/f'omega_absolute_028/navigation/REGIONAL-FEA-{name}.json').read_bytes())
        need((rec['geometry_sha256'],rec['fea_sha256'])==(src,fea),'mismatched dated input pairing')
def proofwrite(p,data):
    from fea_container_028 import write_new
    write_new(p,data)
def build(repo,source,input,sha256,output,packing='packed'):
    need(packing in ('packed','raw'),'unknown authored physical packing')
    root=setup(repo)
    from graph_lod_verify_mf7 import rectangle_strokes
    from viewer_028 import recs
    src=pin(source);levels=[];items={};src_multi=collections.Counter();phy=collections.Counter();st=collections.Counter();pc=collections.Counter()
    with contextlib.closing(sqlite3.connect(Path(source).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        profile=db.execute("select v from meta where k='profile'").fetchone()[0]
        expected_pair(root,profile,src,sha256);need(pin(input)==sha256,'wrong FEA')
        sel={w for w,t in db.execute('select id,tags from ways') if json.loads(t).get('highway') in CLASSES}
        # First find exact geometric keys of eligible road classes. No type or legal movement is inferred from XY.
        def rows():return db.execute('select key,way_id,ax,ay,bx,by from segments')
        for k,w,x,y,u,v in rows():
            if w not in sel:continue
            a,b=(steps(x),steps(y)),(steps(u),steps(v));st['eligible_source_atoms']+=1
            if a==b:st['held_collapsed_e5']+=1;continue
            items[key(a,b)]=(k,a,b)
        for k,w,x,y,u,v in rows():
            f=key((steps(x),steps(y)),(steps(u),steps(v)))
            if f in items:src_multi[f]+=1
    with reader(repo,input,sha256) as (f,l,header):
        need(l[3][10:14]==(50000,100000,200000,500000) and not any(row[3] for row in f.layers[3]),'only empty, canonical upper layer can be extended')
        for i,(_,_,_,n) in enumerate(f.layers[0]):
            if not n:continue
            for (x,y,u,v),_ in recs(f.cell(0,i),n,0):
                k=key((x,y),(u,v))
                if k in items:phy[k]+=1
        ox,oy,ex,ey=l[0][:4];pitch=4096;nx=(ex-ox+pitch)//pitch;ny=(ey-oy+pitch)//pitch;grid=(ox,oy,pitch,pitch,nx,ny)
        cells=collections.defaultdict(list);selected=hashlib.sha256()
        for k,(logical,a,b) in sorted(items.items()):
            if src_multi[k]!=1:st['held_nonsingular_source_geometry_keys']+=1;continue
            if phy[k]!=1:st['held_missing_or_nonsingular_fea_geometry_keys']+=1;continue
            pieces,dropped,seams=rectangle_strokes(grid,(a,b));st['rounded_point_only_fragments']+=dropped;st['selected_atoms']+=1
            selected.update((logical+'\n').encode())
            for ix,(p,q) in pieces:
                x,y=p;u,v=q;cells[ix].append(SH.pack(190,2,1025,2,x,y,4,0,x,y,u-x,v-y));pc[(ix,x,y,u,v)]+=1
        need(pc,'no eligible, source-unique, physically unique geometry')
        # Preserve all earlier physical cell streams, directory addresses, selectors, and records byte-for-byte.
        at=l[3][-1];table=bytearray(10*(nx*ny+1));payload=bytearray()
        prev_raw,prev_stored=struct.unpack_from('>II',header,92);mr,ms=prev_raw,prev_stored
        for ix in range(nx*ny):
            rr=cells.get(ix,());raw=b''.join(rr);need(len(rr)<65536 and len(raw)<=1000000,'coarse cell exceeds evidenced O12 bound')
            b=zlib.compress(raw,9) if rr else b'';b=b if packing=='packed' and len(b)<len(raw) else raw
            struct.pack_into('>IIH',table,ix*10,at+len(table)+len(payload),len(raw),len(rr));payload+=b
            mr=max(mr,len(raw));ms=max(ms,len(b))
        struct.pack_into('>IIH',table,nx*ny*10,at+len(table)+len(payload),0,0)
        head=bytearray(header);struct.pack_into('>II',head,92,mr,ms)
        struct.pack_into('>19i',head,328,ox,oy,ox+pitch*nx-1,oy+pitch*ny-1,pitch,pitch,nx,ny,190,4,50000,100000,200000,500000,0,0,0,0,at)
        with open(input,'rb') as fh:fh.seek(404);preserved=fh.read(at-404)
        proofwrite(output,bytes(head)+preserved+table+payload)
    out_sha=pin(output)
    with reader(repo,output,out_sha) as (g,l,h):
        for j,layer in enumerate(g.layers):
            levels.append({'level':j,'cells':len(layer),'occupied':sum(bool(q[3]) for q in layer),'records':sum(q[3] for q in layer)})
        decoded=collections.Counter((ix,*coords) for ix,coords,lab in records(g,l,3,200000))
        need(pc==decoded,'independent coarse coordinates differ')
        for scale in (50000,100000,500000):need(not any(records(g,l,3,scale)),'mask leaked to adjacent scale')
    return dict(profile=profile,input_fea_sha256=sha256,geometry_sha256=src,fea_sha256=out_sha,levels=levels,packing=packing,matching=st,selected_logical_ids_sha256=selected.hexdigest(),lower_level_payload_sha256=hashlib.sha256(preserved).hexdigest(),unique_source_and_physical_stroke_required=True,actual_type190_records=sum(pc.values()),selector={'kind':190,'mask':4,'scale':200000,'encoding':'O12 authored policy, not inferred OEM semantics'},new_native_scales=0,road_permissions=0,real_s8=0,native_atlas=False,drivable=False)
def records(f,ls,j,scale):
    from viewer_028 import recs
    l=ls[j];keys=l[10:10+l[9]];need(scale in keys,'scale does not belong to layer');mask=1<<keys.index(scale)
    for ix,(_,_,_,n) in enumerate(f.layers[j]):
        if not n:continue
        body=f.cell(j,ix)
        if j in (0,1):
            for coord,name in recs(body,n,j):
                if mask==1:yield ix,coord,name
        else:
            need(j==3 and l[8]==190 and len(body)==30*n,'unexpected upper layer or body size')
            west=l[0]+ix%l[6]*l[4];south=l[1]+ix//l[6]*l[5]
            for typ,fl,sub,num,x,y,m,nul,p,q,dx,dy in SH.iter_unpack(body):
                need((typ,fl,sub,num,m,nul,p,q)==(190,2,1025,2,4,0,x,y) and (dx or dy),'invalid coarse vector')
                u,v=x+dx,y+dy;need(west<=min(x,u)<=max(x,u)<=min(west+l[4],l[2]) and south<=min(y,v)<=max(y,v)<=min(south+l[5],l[3]),'coarse vector outside owner')
                if mask&m:yield ix,(x,y,u,v),None
def render(repo,input,sha256,level,scale,output,angle=0,zoom=1,pan=(0,0),street='',overlay=None):
    setup(repo);need(0<=level<4 and math.isfinite(angle) and 0<zoom<=64,'camera')
    with reader(repo,input,sha256) as (f,l,h):
        x,y,X,Y=l[0][:4];w,hg=1024,660;fac=min((w-52)/(X-x),(hg-100)/(Y-y))*zoom;cx=(x+X)/2+pan[0];cy=(y+Y)/2+pan[1]
        if street:
            need(level==1,'physical street label search requires label layer')
            hits=[v for _,v,n in records(f,l,1,1000) if n and n.casefold().startswith(street.casefold())]
            need(hits,'no matching physical FEA labels');cx,cy=hits[0][:2]
        rot=math.radians(angle);co,si=math.cos(rot),math.sin(rot)
        def camera(x,y):
            a,b=(x-cx)*fac,(y-cy)*fac;return (round(w/2+a*co-b*si),round(hg/2-a*si-b*co))
        im=Image.new('RGB',(w,hg),(18,29,37));d=ImageDraw.Draw(im);n=0
        def font(size,bold=False):
            try:return ImageFont.truetype('DejaVuSans'+('-Bold' if bold else '')+'.ttf',size)
            except OSError:return ImageFont.load_default(size=size)
        occupied=set();shown=0
        # Diagnostic only: avoid colliding screen labels without altering an FEA record or moving its anchor.
        if level==1:
            for _,(x,y,u,v),_ in records(f,l,0,50):d.line((camera(x,y),camera(u,v)),fill='#395560')
        labfont=font(12)
        for ix,(x,y,u,v),label in records(f,l,level,scale):
            p,q=camera(x,y),camera(u,v);n+=1
            if label:
                px,py=p
                if not (10<=px<w-25 and 60<=py<hg-48):continue
                right=px+8+max(10,round(d.textlength(label,font=labfont)))
                if right>=w-5:continue
                bins={(a,b) for a in range(px//16,right//16+1) for b in range((py-7)//12,(py+9)//12+1)}
                if not bins.isdisjoint(occupied):continue
                occupied.update(bins);d.ellipse((px-2,py-2,px+2,py+2),fill='#eead64')
                d.text((px+5,py),label,font=labfont,fill='#fed39b',anchor='lm',stroke_width=2,stroke_fill='#121e27');shown+=1
            else:d.line((p,q),fill='#85c4c3',width=1 if level==0 else 2)
        if overlay:
            for _,_,_,x,y,u,v in overlay['geometry_witnesses']:
                p,q=camera(x,y),camera(u,v);d.line((p,q),fill='#ffb762',width=3)
            for _,_,_,x,y in overlay['label_witnesses']:
                px,py=camera(x,y);d.ellipse((px-4,py-4,px+4,py+4),fill='#ffd39a',outline='#152128')
                t=overlay['label'];bbox=d.textbbox((px+8,py-9),t,font=font(13,True));d.rectangle((bbox[0]-3,bbox[1]-2,bbox[2]+3,bbox[3]+2),fill='#21333b')
                d.text((px+8,py-9),t,font=font(13,True),fill='#ffd39a')
        d.rectangle((0,0,w,47),fill='#243943');d.rectangle((0,0,5,47),fill='#f6ac5b')
        d.text((16,12),'LAB / NON_DRIVABLE',font=font(17,True),fill='#ffcc87')
        d.text((250,12),f'Physical FEA  ·  level {level}  /  1:{scale:,}',font=font(16),fill='#e1edf0')
        d.text((w-16,14),f'{n:,} records',anchor='ra',font=font(14),fill='#c3d5d8')
        d.rectangle((0,hg-32,w,hg),fill='#243943')
        d.text((15,hg-25),f'© OpenStreetMap contributors   ·   {sha256[:16]}',font=font(13),fill='#c1d1d3')
        d.text((w-15,hg-25),'Independent diagnostic view   /   not Siemens Atlas',anchor='ra',font=font(13),fill='#c1d1d3')
        with open(output,'xb') as out:im.save(out,'PNG')
        return dict(records=n,displayed_labels=shown,png_sha256=pin(output),map_pixels_sha256=hashlib.sha256(im.crop((0,48,w,hg-32)).tobytes()).hexdigest(),fea_sha256=sha256,level=level,scale=scale,headless=True,native_atlas=False,angle=angle,zoom=zoom)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--repo',required=True);s=p.add_subparsers(dest='action',required=True)
    for act in ('build','render'):
        a=s.add_parser(act);a.add_argument('--input',required=True);a.add_argument('--sha256',required=True);a.add_argument('--output',required=True);a.add_argument('--report')
        if act=='build':a.add_argument('--source',required=True);a.add_argument('--packing',choices=['packed','raw'],default='packed')
        else:
            a.add_argument('--level',type=int,required=True);a.add_argument('--scale',type=int,required=True);a.add_argument('--angle',type=float,default=0);a.add_argument('--zoom',type=float,default=1);a.add_argument('--pan',nargs=2,type=float,default=(0,0));a.add_argument('--street',default='')
    kw=vars(p.parse_args());fn={'build':build,'render':render}[kw.pop('action')];rp=kw.pop('report');out=fn(**kw);js=json.dumps(out,sort_keys=True,indent=2)+'\n'
    if rp:proofwrite(rp,js.encode())
    print(js,end='')
if __name__=='__main__': main()
